"""Pinned expectations for plugins/ft/adapter/gate.py (values taken from the Admin originals gate_refused and
_plan_required of 1.0.23; the originals are not imported)."""
from types import SimpleNamespace

from netops_core.plugins.ft.adapter import gate

SUPPORT = {"status": "untested", "device_version": "v7.6.8", "tested_versions": ["v7.4.9"]}


def _exc(plan):
    return SimpleNamespace(plan=plan, reasons=["r1"], reason_codes=["admin_gate_refused"],
                           reason_details=[{"axis": "admin_gate"}])


def test_refused_reply_single_operation():
    plan = {"platform": "fortios", "vdom": "root", "firmware": "v7.6.8", "table": "system ntp", "op": "update",
            "key": "-", "commands": ["config system ntp", "end"], "plan_sha256": "ignored"}
    assert gate.refused_reply("fw1", _exc(plan), SUPPORT) == {
        "result": "refused", "device": "fw1", "reasons": ["r1"], "reason_codes": ["admin_gate_refused"],
        "reason_details": [{"axis": "admin_gate"}], "platform": "fortios", "vdom": "root", "firmware": "v7.6.8",
        "firmware_support": SUPPORT, "table": "system ntp", "op": "update", "key": "-",
        "commands": ["config system ntp", "end"]}


def test_refused_reply_batch_without_vdom_and_commands():
    steps = [{"table": "firewall address", "op": "create", "key": "a", "commands": ["x"], "firmware_support": SUPPORT,
              "plan_sha256": "dropped"}, {"table": "firewall address", "op": "delete", "key": "b"}]
    plan = {"platform": "fortios", "firmware": None, "op": "batch", "commands": None, "batch_steps": steps}
    assert gate.refused_reply("fw2", _exc(plan), None) == {
        "result": "refused", "device": "fw2", "reasons": ["r1"], "reason_codes": ["admin_gate_refused"],
        "reason_details": [{"axis": "admin_gate"}], "platform": "fortios", "firmware": None, "firmware_support": None,
        "table": None, "op": "batch", "key": None, "commands": [],
        "operations": [{"table": "firewall address", "op": "create", "key": "a", "commands": ["x"],
                        "firmware_support": SUPPORT}, {"table": "firewall address", "op": "delete", "key": "b"}]}


def test_preview_reason_ipsec_phase2():
    assert gate.preview_reason("fortios", "vpn ipsec phase2-interface", False) == "fortios_ipsec_preview_required"
    assert gate.preview_reason("fortios", "vpn ipsec phase2-interface", True) == "fortios_ipsec_preview_required"


def test_preview_reason_registered_tables():
    assert gate.preview_reason("fortios", "system dhcp server", False) == "fortios_service_preview_required"
    assert gate.preview_reason("fortios", "log syslogd setting", False) == "fortios_service_preview_required"
    assert gate.preview_reason("fortios", "system ntp", False) == "fortios_object_preview_required"


def test_preview_reason_not_named():
    # a batch or transaction keeps the generic code of the role, so do other platforms and unknown tables
    assert gate.preview_reason("fortios", "system dhcp server", True) is None
    assert gate.preview_reason("fortios", "no such table", False) is None
    assert gate.preview_reason("eos", "system ntp", False) is None
    assert gate.preview_reason("fortios", None, False) is None


def test_refusal_keeps_masked_commands_in_plan_and_step():
    commands = ['edit "example"', 'set passwd "<redacted-secret>"', 'set status enable']
    plan = {"platform": "fortios", "op": "batch", "commands": list(commands),
            "batch_steps": [{"table": "user local", "commands": list(commands)}]}
    reply = gate.refused_reply("fw", _exc(plan), SUPPORT)
    assert reply["commands"] == commands
    assert reply["operations"] == [{"table": "user local", "commands": commands}]
