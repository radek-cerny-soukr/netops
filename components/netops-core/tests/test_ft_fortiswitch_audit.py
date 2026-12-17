"""Synthetic variants of Auditor's FortiSwitch contract and cut/foreign record fixtures."""

import pytest

from netops_core import domain_schema
from netops_core.plugins.ft.audit import fortiswitch_audit as audit

SERIAL = "S00000000001"
SECTION = audit.MANAGED_SWITCH
FRAME = f"config {SECTION}\n"


def test_managed_switch_round_trip():
    steps = audit.ssh_steps(SERIAL)
    assert steps[0].identity
    assert all(isinstance(step, domain_schema.SSHStep) for step in steps)
    assert tuple(step.section for step in steps) == (audit.STATUS, audit.HA_STATUS, *audit.SHOW_SECTIONS,
                                                    *audit.OPERATIONAL)
    body = FRAME + f' edit "{SERIAL}"\n  set sn "{SERIAL}"\n next\nend'
    answer = audit.classify(SECTION, f"{steps[2].command}\r\n{body}\r\ncontroller # ", serial=SERIAL)
    assert answer.complete and not answer.empty
    assert answer.tree.entries[SERIAL].value("sn") == SERIAL


def test_empty_table_is_complete():
    answer = audit.classify(SECTION, FRAME + "end\ncontroller #", serial=SERIAL)
    assert answer.complete and answer.empty


@pytest.mark.parametrize("tail,reason", [
    ("end", "truncated"),
    (f" edit {SERIAL}\ncontroller #", "truncated"),
    (" edit S00000000002\n next\nend\ncontroller #", "truncated"),
    ("--More--\ncontroller #", "unrecognized-output"),
])
def test_incomplete_record_has_no_tree(tail, reason):
    answer = audit.classify(SECTION, FRAME + tail, serial=SERIAL)
    assert answer.visibility == domain_schema.SectionVisibility(domain_schema.INCOMPLETE, reason)
    assert not answer.complete and not answer.empty and answer.tree is None


def test_denial_requires_proven_controller():
    reply = "Command fail. Return code -61\ncontroller $"
    assert audit.classify(SECTION, reply, serial=SERIAL).visibility == audit.REJECTED
    known = ("FortiGate-60F", "7.6.9", "3752")
    assert audit.classify(SECTION, reply, serial=SERIAL, controller_release=known).visibility == audit.DENIED
