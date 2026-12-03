"""E15.2 FOS-18: targeted URL entries of a URL filter table that a web filter profile uses (1.0.16).

The real path (execute -> engine -> production access over the OpenSSH test client -> fake_fortios_e15, whose
layout is the measured one of fixtures/fortios_7_6_8_e15). FortiOS appends a created entry at the end of the table
and the first matching entry decides; an entry deleted and created again lands at the end (measured), so only the
last entry is deleted and its undo appends it again only while the rest is the one the delete was planned against.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from fake_fortios_e15 import FakeFortiOSE15, profile_lines
from test_af34_secrets import ask, keyed_enrollment, lab, steps  # noqa: F401 (fixture)
from test_e15_fortios_users import POLICY, protect
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)

from netops_admin import execute
from netops_admin.errors import Rejected

ENTRIES = "webfilter urlfilter/entries"
FIXTURES = Path(__file__).parent / "fixtures" / "fortios_7_6_8_e15"
MEASURED = {"1": {"url": "www.example.com"}, "2": {"url": "*.example.org", "type": "wildcard", "action": "block"},
            "3": {"url": "e15.example.net", "action": "allow"}}
EXEMPT = {"url": "*.example.com", "type": "wildcard", "action": "exempt"}


def device(bound=True, entries=MEASURED, extra=()):
    item = FakeFortiOSE15()
    item.add_url_table("915", entries, name="E15-urls")
    item.snapshot_extra = [*(profile_lines() if bound else ()), *extra]
    return item


def order(runtime):
    return list(runtime.lab.device.entries("915"))


def create(runtime, key="915:4", changes=EXEMPT, **extra):
    request = ask(ENTRIES, key, "create", changes, **extra)
    return execute.preview(runtime, "lab", request), request


def test_the_simulator_prints_the_measured_table():
    text = (FIXTURES / "urlfilter-created.txt").read_text()
    measured = text.split("FortiGate-60F # show webfilter urlfilter 915\n", 1)[1].strip()
    assert "\n".join(device().table_lines("webfilter urlfilter")) == measured


def test_an_exempt_entry_is_appended_and_its_undo_removes_it(lab):
    runtime = lab(device())
    preview, request = create(runtime)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    assert order(runtime) == ["1", "2", "3", "4"]
    assert runtime.lab.device.entries()["4"] == {"url": "*.example.com", "type": "wildcard", "action": "exempt"}
    back = execute.preview_undo(runtime, record["change_id"], "remove the entry", issue=True)
    assert back["result"] == "ready", back
    assert execute.undo(runtime, record["change_id"], "remove the entry", back["plan_sha256"])["result"] == "confirmed"
    assert order(runtime) == ["1", "2", "3"]


def test_preview_warns_about_the_first_enabled_earlier_match(lab):
    runtime = lab(device(entries={
        "7": {"url": "*.example.org", "type": "wildcard", "status": "disable"},
        "9": {"url": "*.example.org", "type": "wildcard", "action": "block"},
        "3": {"url": "test.example.org", "action": "allow"},
    }))
    changes = {"url": "test.example.org", "type": "simple", "action": "allow"}
    preview, request = create(runtime, changes=changes)
    assert preview["result"] == "ready", preview
    assert [warning["earlier_entry"] for warning in preview["warnings"]] == ["915:9"]
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)


def test_preview_omits_warnings_for_unrelated_entries_and_deletes(lab):
    runtime = lab(device())
    preview, _ = create(runtime, changes={"url": "unrelated.invalid", "type": "simple", "action": "block"})
    assert preview["result"] == "ready" and "warnings" not in preview
    deletion = execute.preview(runtime, "lab", ask(ENTRIES, "915:3", "delete", {}))
    assert deletion["result"] == "ready" and "warnings" not in deletion


def test_the_last_entry_is_deleted_and_its_undo_puts_it_back_in_place(lab):
    runtime = lab(device())
    shown = runtime.lab.device.table_lines("webfilter urlfilter")
    preview = execute.preview(runtime, "lab", ask(ENTRIES, "915:3", "delete", {}))
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab", ask(ENTRIES, "915:3", "delete", {}),
                           expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    assert order(runtime) == ["1", "2"]
    back = execute.preview_undo(runtime, record["change_id"], "restore the entry", issue=True)
    assert back["result"] == "ready", back
    assert execute.undo(runtime, record["change_id"], "restore the entry", back["plan_sha256"])["result"] == "confirmed"
    assert order(runtime) == ["1", "2", "3"]
    assert runtime.lab.device.table_lines("webfilter urlfilter") == shown  # the show before the delete


def test_an_entry_before_the_last_is_never_deleted(lab):
    """RED on the generic nested delete: entry 2 deleted and created again lands after entry 3 (measured), so its
    undo would change which entry matches first."""
    runtime = lab(device())
    refused = execute.preview(runtime, "lab", ask(ENTRIES, "915:2", "delete", {}))
    assert refused["reason_codes"] == ["fortios_webfilter_order"], refused


def test_the_undo_of_a_delete_after_a_later_entry_is_refused(lab):
    runtime = lab(device())
    preview = execute.preview(runtime, "lab", ask(ENTRIES, "915:3", "delete", {}))
    record = execute.apply(runtime, "lab", ask(ENTRIES, "915:3", "delete", {}),
                           expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)
    changed = runtime.lab.device
    changed.entries()["7"] = {"url": "later.example.com", "action": "block"}  # outside NetOps
    runtime.lab.store(changed)
    back = execute.preview_undo(runtime, record["change_id"], "restore the entry", issue=True)
    assert back["result"] == "rejected", back
    assert order(runtime) == ["1", "2", "7"]


@pytest.mark.parametrize("bound", [False, None])
def test_a_table_no_profile_uses_or_a_missing_table_is_unbound(lab, bound):
    item = device(bound=bool(bound))
    if bound is None:
        item.tables["webfilter urlfilter"].objects.clear()
        item.snapshot_extra = profile_lines()
    runtime = lab(item)
    refused, _request = create(runtime)
    assert refused["reason_codes"] == ["fortios_webfilter_unbound"], refused


@pytest.mark.parametrize("changes", [
    {"url": "^www\\.example\\.com$", "type": "regex", "action": "exempt"},
    {"url": "user:secret@www.example.com", "type": "simple", "action": "exempt"},
    {"url": "www.example.com/?token=x", "type": "simple", "action": "exempt"},
    {"url": "www.example.com", "type": "simple", "action": "monitor"},
    {"url": "www.example.com", "type": "simple", "action": "block", "status": "disable"},
    {"url": "www.example.com", "type": "simple", "action": "exempt", "exempt": "av"},
])
def test_regex_credentials_and_unmanaged_options_are_refused(lab, changes):
    runtime = lab(device())
    refused, _request = create(runtime, changes=changes)
    assert refused["result"] == "rejected", refused
    assert "user:secret" not in str(refused) and "token=x" not in str(refused)
    assert not runtime.lab.device.applied_blocks


def test_an_existing_entry_id_is_not_created_again(lab):
    runtime = lab(device())
    refused, _request = create(runtime, key="915:2")
    assert refused["result"] == "rejected", refused
    assert order(runtime) == ["1", "2", "3"]


@pytest.mark.parametrize("use", ["policy", "profile-group"])
def test_an_entry_of_a_table_an_enabled_policy_uses_needs_endpoint_impact(lab, use):
    if use == "policy":
        item = device()
        item.policies["9"] = {**POLICY, "utm-status": "enable", "webfilter-profile": "e15-wf"}
    else:
        item = device(extra=["config firewall profile-group", '    edit "e15-pg"', '        set webfilter-profile "e15-wf"',
                             "    next", "end"])
        item.policies["9"] = {**POLICY, "utm-status": "enable", "profile-type": "group", "profile-group": "e15-pg"}
    runtime = lab(item)
    refused, _request = create(runtime)
    assert refused["reason_codes"] == ["fortios_policy_impact_required"], refused
    assert "firewall policy 9" in " ".join(refused["reasons"])
    preview, request = create(runtime, endpoint_impact="915:4")
    assert preview["result"] == "ready", preview
    wrong = execute.preview(runtime, "lab", replace(request, endpoint_impact="915:3"))
    assert wrong["reason_codes"] == ["fortios_policy_impact_required"], wrong
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", steps(record)


def test_an_entry_of_a_protected_policy_is_refused_even_with_endpoint_impact(lab):
    item = device()
    item.policies["9"] = {**POLICY, "utm-status": "enable", "webfilter-profile": "e15-wf"}
    runtime = lab(item)
    protect(runtime, "9")
    refused, _request = create(runtime, endpoint_impact="915:4")
    assert refused["reason_codes"] == ["fortios_admin_scope"], refused


def test_a_profile_named_by_an_unknown_table_is_refused(lab):
    runtime = lab(device(extra=["config firewall security-policy", "    edit 4", '        set webfilter-profile "e15-wf"',
                                "    next", "end"]))
    refused, _request = create(runtime, endpoint_impact="915:4")
    assert refused["reason_codes"] == ["fortios_reference_unknown"], refused


class Prepending(FakeFortiOSE15):
    """A device that would put a new entry first: the readback of the whole table must not confirm it."""

    def _run(self, lines, automatic=False):
        done = super()._run(lines, automatic)
        entries = self.entries("915")
        if "4" in entries and list(entries)[0] != "4":
            moved = {"4": entries.pop("4"), **entries}
            entries.clear()
            entries.update(moved)
        return done


def test_an_entry_that_is_not_last_after_the_write_is_not_confirmed(lab):
    item = Prepending()
    item.add_url_table("915", MEASURED)
    item.snapshot_extra = profile_lines()
    runtime = lab(item)
    preview, request = create(runtime)
    record = execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] != "confirmed", steps(record)


def test_apply_of_an_entry_without_the_approved_hash_is_refused_before_any_session(lab):
    runtime = lab(device())
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "lab", ask(ENTRIES, "915:4", "create", EXEMPT))
    assert refused.value.reason_codes == ["fortios_object_preview_required"]
    assert not runtime.accesses and not runtime.lab.device.applied_blocks


@pytest.mark.parametrize(("profile", "groups", "code"), [
    ("e15-rw", {"utmgrp": "read"}, "fortios_write_permission_required"),
    ("e15-rw", {"utmgrp": "custom"}, "fortios_write_permission_required"),
    ("e15-rw", {"utmgrp": "read-write"}, None),
    ("super_admin", {}, None),
])
def test_the_write_account_needs_utmgrp_read_write(lab, profile, groups, code):
    """The timed cli-script safeguard of 7.6 runs without an access profile of its own; the write account that
    installs it needs the group of the table read-write, a read-only or custom group refuses before any write."""
    item = device()
    item.write_profile = (profile, groups)
    runtime = lab(item)
    preview, request = create(runtime)
    if code is None:
        assert preview["result"] == "ready", preview
    else:
        assert preview["reason_codes"] == [code], preview
        assert not runtime.lab.device.applied_blocks


def test_a_url_entry_refuses_an_unidentified_write_profile(lab):
    item = device()
    item.write_profile = None
    preview, _request = create(lab(item))
    assert preview["reason_codes"] == ["fortios_write_permission_required"], preview


def test_the_e15_tables_are_opt_in(lab):
    from dataclasses import replace
    runtime = lab(device())
    current = runtime.config.devices["lab"]
    runtime.config = replace(runtime.config, devices={"lab": replace(current, opt_in=())})
    with pytest.raises(Rejected, match="opt_in"):
        execute.preview(runtime, "lab", ask(ENTRIES, "915:4", "create", EXEMPT))
    assert not runtime.lab.device.applied_blocks
