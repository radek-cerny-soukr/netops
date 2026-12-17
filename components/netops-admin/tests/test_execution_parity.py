"""Public results and journal transitions pinned to the released Admin, including refusals and redaction."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import execute
from netops_admin.errors import Rejected
import test_fortiadc_audit_gate as audit
import test_fortiadc_snmp_lifecycle as snmp
from test_fortiadc_snmp_lifecycle import appliance


def check(case, value):
    data = json.dumps(value, sort_keys=True).encode()
    pins = json.loads(Path(__file__).with_name("fixtures").joinpath("execution_1_0_23.json").read_text())
    assert hashlib.sha256(data).hexdigest() == pins[case]


@pytest.mark.parametrize("case", ["confirmed", "lost", "incomplete", "unreadable", "finding"])
def test_audit_and_recovery(tmp_path, case):
    device = audit.FakeADC()
    marker = "PrivateAuditFixture"
    if case == "lost":
        device.audit_failure_after_apply = audit.AuditSessionLost("timeout")
    elif case == "incomplete":
        device.audit_text_after_apply = audit.fx.with_second_vdom(audit.fx.export(audit.LOGIN))
    elif case == "unreadable":
        device.audit_failure_after_apply = audit.fortiadc_audit_rejected("truncated")
    elif case == "finding":
        device.audit_text_after_apply = audit.fx.with_open_admin(audit.fx.export(audit.LOGIN), name=marker)
    runtime, record = audit._applied(tmp_path, device)
    assert marker not in json.dumps(runtime.store.operation(record["change_id"]))
    trace = [record["result"], record.get("reason"), record.get("reason_codes"), audit.steps(record),
             record.get("audit_findings"), len(device.applied_blocks)]
    if case == "lost":
        trace.extend((item["result"], audit.steps(item)) for item in execute.recover(runtime, "adc"))
    check(case, trace)


@pytest.mark.parametrize("table", ["vpn ipsec phase2-interface", "firewall address", "other"])
def test_missing_preview(table):
    with pytest.raises(Rejected) as refused:
        execute._plan_required(SimpleNamespace(platform="fortios"), SimpleNamespace(table=table, op="update"), None)
    exc = refused.value
    check(table, [exc.reasons, exc.reason_codes, exc.reason_details])


def test_undo_refusal_and_masked_commands(appliance):
    device, runtime = appliance
    _, created = snmp.apply("create", "create")
    _, removed = snmp.apply("delete", "delete")
    rotated = "changed-vault-fixture"
    device.vault_values["ADC_AUTH"] = rotated
    reply = snmp.mcp_server.admin_undo_preview(removed["change_id"], "restore earlier state")
    record = runtime.store.operation(created["change_id"])
    output = json.dumps([record, runtime.store.operation(removed["change_id"]), created, removed, reply])
    for value in (*snmp.SLOTS.values(), rotated):
        assert value not in output
    check("snmp", [record["plan"]["commands"], created["result"], removed["result"],
                   reply["result"], reply["reason_codes"], len(device.writes)])
