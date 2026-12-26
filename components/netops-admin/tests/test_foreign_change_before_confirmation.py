"""A change of someone else between the snapshot after the write and the confirmation is found while the safeguard is
still armed: Admin does not confirm its own change, the safeguard returns it and the device is blocked."""
from __future__ import annotations

import pytest

from conftest import watch_export_status  # noqa: F401 (fixture)
from fake_fortios import FakeFortiOS
from test_execute import request as fortios_request
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)
from test_junos_ssh_connections import wire

from netops_admin import audit_gate, execute


def insert(lines, header, line):
    assert header in lines
    lines.insert(lines.index(header) + 1, line)


FOREIGN = {
    "ios": lambda fake: insert(fake.lines, "ip forward-protocol nd", "ip host foreign 192.0.2.77"),
    "iosxe": lambda fake: insert(fake.lines, "ip forward-protocol nd", "ip host foreign 192.0.2.77"),
    "nxos": lambda fake: insert(fake.body, "interface mgmt0", "  description someone else"),
    "eos": lambda fake: insert(fake.lines, "interface Ethernet11", "   description someone else"),
    "exos": lambda fake: fake.vlans["DATA"].update(description="someone else"),
}


def after_the_audit(monkeypatch, action):
    """The audit of the changed configuration runs (the first one is that of the state before), then someone else
    writes."""
    audited, audits = audit_gate.new_blocking, []

    def auditing(*arguments, **options):
        found = audited(*arguments, **options)
        audits.append(None)
        if len(audits) == 2:
            action()
        return found

    monkeypatch.setattr(audit_gate, "new_blocking", auditing)
    return audits


def check(runtime, name, record, audits):
    steps = [step["step"] for step in record["steps"]]
    assert len(audits) == 2 and "audit_passed" in steps
    assert "final_check_failed" in steps and "confirm_start" not in steps, steps
    assert record["final_check_differences"] == ["configuration outside the planned object changed"]
    assert (record["result"], record["reason"]) == ("reverted", "foreign change"), steps
    assert runtime.store.blocked(name)["reason"] == "foreign change"


@pytest.mark.parametrize("platform", list(FOREIGN))
def test_a_foreign_change_before_the_confirmation_returns_the_change(tmp_path, monkeypatch, platform):
    runtime, name, item, transport = wire(tmp_path, monkeypatch, platform)
    before = transport.device.snapshot()
    preview = execute.preview(runtime, name, item)
    assert preview["result"] == "ready", preview
    audits = after_the_audit(monkeypatch, lambda: FOREIGN[platform](transport.device))
    record = execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"])
    check(runtime, name, record, audits)
    # EXOS returns only its own object, the others the whole configuration
    left = transport.device.snapshot()
    assert (left != before and "someone else" in left) if platform == "exos" else left == before


def test_a_foreign_change_before_the_confirmation_on_fortios(tmp_path, monkeypatch, runtime_for):  # noqa: F811
    runtime = runtime_for(tmp_path, FakeFortiOS())
    preview = execute.preview(runtime, "lab", fortios_request())
    assert preview["result"] == "ready", preview

    def foreign():
        device = runtime.lab.device
        device.addresses["srv-web"]["comment"] = "someone else"
        runtime.lab.store(device)

    audits = after_the_audit(monkeypatch, foreign)
    record = execute.apply(runtime, "lab", fortios_request(), expected_plan_sha256=preview["plan_sha256"])
    check(runtime, "lab", record, audits)
    left = runtime.lab.device
    assert "new-host" not in left.addresses and left.addresses["srv-web"]["comment"] == "someone else"


@pytest.mark.parametrize("platform", list(FOREIGN))
def test_a_difference_outside_the_plan_right_after_the_write_blames_nobody(tmp_path, monkeypatch, platform):
    """Admin cannot tell a side effect of its own change from a change of someone else made at the same moment."""
    runtime, name, item, transport = wire(tmp_path, monkeypatch, platform)
    preview = execute.preview(runtime, name, item)
    write = transport.apply

    def with_side_effect(target, lines, spec):
        accepted = write(target, lines, spec)
        if any(line in preview["commands"] for line in lines if "description" in str(line)):
            monkeypatch.setattr(transport, "apply", write)
            FOREIGN[platform](transport.device)
        return accepted

    monkeypatch.setattr(transport, "apply", with_side_effect)
    record = execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"])
    assert transport.apply == write and "postcheck_failed" in [step["step"] for step in record["steps"]]
    assert (record["result"], record["reason"]) == ("reverted", "the configuration also changed outside the plan")
    assert runtime.store.blocked(name)["reason"] == record["reason"]
