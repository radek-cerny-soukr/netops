"""E15.1 FOS-16: the SNMP agent (system snmp sysinfo) and the status of an SNMPv3 user (1.0.16).

The real path (execute -> engine -> production access over the OpenSSH test client -> fake_fortios_af34). The agent
is a singleton (key "-"): status, description, contact-info and location; the engine ID and the trap thresholds are
not in the profile and a request naming them is refused. Turning the agent on or off while a community or an SNMPv3
user is enabled needs endpoint_impact "-".
"""
from __future__ import annotations

import pytest
from fake_fortios_af34 import SNMP, SYSINFO, FakeFortiOSAF34
from fake_fortios_e15 import FakeFortiOSE15
from test_af34_secrets import ask, lab, no_canary, steps  # noqa: F401 (fixture)
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)

from netops_admin import execute
from netops_admin.errors import Rejected

TEXT = {"description": "Lab FortiGate", "contact-info": "noc@example.com", "location": "Rack 1 (lab)"}


def sysinfo(runtime, changes, **extra):
    request = ask(SYSINFO, "-", "update", changes, **extra)
    return execute.preview(runtime, "lab", request), request


def test_the_agent_text_and_status_change_and_return_to_the_defaults(lab, tmp_path):
    runtime = lab(FakeFortiOSE15())
    preview, request = sysinfo(runtime, {**TEXT, "status": "enable"})
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    table = runtime.lab.device.tables[SYSINFO]
    assert table.attrs == {**TEXT, "status": "enable"}
    back = execute.preview_undo(runtime, record["change_id"], "return the agent", issue=True)
    assert back["result"] == "ready", back
    assert execute.undo(runtime, record["change_id"], "return the agent", back["plan_sha256"])["result"] == "confirmed"
    shown = "\n".join(runtime.lab.device.table_lines(SYSINFO))
    assert shown == "config system snmp sysinfo\nend"  # the whole show of the defaults, as measured
    no_canary(runtime, tmp_path, preview)


def test_turning_the_agent_on_with_an_enabled_snmp_user_needs_endpoint_impact(lab):
    device = FakeFortiOSE15()
    device.tables[SNMP].objects["e15-snmp"] = {"attrs": {"security-level": "auth-priv", "auth-proto": "sha256",
                                                         "auth-pwd": "ENC ZTE1LWF1dGg=", "priv-proto": "aes256",
                                                         "priv-pwd": "ENC ZTE1LXByaXY="}, "children": {}}
    runtime = lab(device)
    refused, _request = sysinfo(runtime, {"status": "enable"})
    assert refused["reason_codes"] == ["endpoint_impact_required"], refused
    assert "system snmp user e15-snmp" in " ".join(refused["reasons"])
    text_only, _request = sysinfo(runtime, {"location": "Rack 2"})
    assert text_only["result"] == "ready", text_only  # the text alone answers nobody new
    ready, request = sysinfo(runtime, {"status": "enable"}, endpoint_impact="-")
    assert ready["result"] == "ready", ready
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=ready["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    back = execute.preview_undo(runtime, record["change_id"], "agent off", issue=True)
    assert back["result"] == "ready", back  # the undo needs no endpoint_impact
    assert execute.undo(runtime, record["change_id"], "agent off", back["plan_sha256"])["result"] == "confirmed"


def test_the_agent_refuses_an_unidentified_write_profile(lab):
    preview, _request = sysinfo(lab(), {"location": "Rack 1"})
    assert preview["reason_codes"] == ["fortios_write_permission_required"], preview


@pytest.mark.parametrize("name", ["engine-id", "engine-id-type", "trap-high-cpu-threshold"])
def test_the_engine_id_and_the_thresholds_are_refused(lab, name):
    runtime = lab()
    refused, _request = sysinfo(runtime, {name: "netops"})
    assert refused["result"] == "rejected", refused
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("value", ['say "hi"', "back\\slash", "x" * 256, "line\nbreak"])
def test_a_text_outside_the_alphabet_or_length_is_refused(lab, value):
    runtime = lab()
    refused, _request = sysinfo(runtime, {"description": value})
    assert refused["result"] == "rejected", refused


def test_apply_of_the_agent_without_the_approved_hash_is_refused_before_any_session(lab):
    runtime = lab()
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", ask(SYSINFO, "-", "update", {"location": "Rack 1"}))
    assert refused.value.reason_codes == ["fortios_object_preview_required"]
    assert not runtime.accesses and not runtime.lab.device.applied_blocks


def test_an_snmp_user_status_change_never_carries_a_key(lab, tmp_path):
    device = FakeFortiOSAF34()
    device.tables[SNMP].objects["e15-snmp"] = {"attrs": {"status": "disable", "security-level": "auth-priv",
                                                         "auth-proto": "sha256", "auth-pwd": "ENC ZTE1LWF1dGg=",
                                                         "priv-proto": "aes256", "priv-pwd": "ENC ZTE1LXByaXY="},
                                               "children": {}}
    runtime = lab(device)
    preview = execute.preview(runtime, "lab", ask(SNMP, "e15-snmp", "update", {"status": "enable",
                                                                               "notify-hosts": "192.0.2.20"}))
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab", ask(SNMP, "e15-snmp", "update", {"status": "enable",
                                                                            "notify-hosts": "192.0.2.20"}),
                           expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    blocks = "\n".join("\n".join(block) for block in runtime.lab.device.applied_blocks)
    assert "auth-pwd" not in blocks and "priv-pwd" not in blocks and "ENC" not in blocks
    no_canary(runtime, tmp_path, preview)


def test_the_agent_needs_sysgrp_read_write_of_the_write_account(lab):
    from fake_fortios_e15 import FakeFortiOSE15
    item = FakeFortiOSE15()
    item.write_profile = ("e15-rw", {"sysgrp": "read"})
    runtime = lab(item)
    refused, _request = sysinfo(runtime, {"location": "Rack 1"})
    assert refused["reason_codes"] == ["fortios_write_permission_required"], refused
    assert "sysgrp" in refused["reasons"][0]
