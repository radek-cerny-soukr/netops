from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from enrollment_helpers import certify
from test_af34_secrets import keyed_enrollment, lab, runtime_for  # noqa: F401 (fixtures)
from test_fortios_firewall_commit import ADDRESS, POLICY, Lab, STEP_ADDRESS, STEP_POLICY, batch
from test_fortios_oneshot import Switch, apply, prepare, runtime_for as switch_runtime

from netops_admin import exec_fortios, execute, fortios_redact
from netops_admin.access import DeviceAccess
from netops_admin.errors import Rejected

CAPTURES = Path(__file__).parent / "fixtures/fortios_audit_snapshot"
FIXTURE_SECRET = "fixture-only-audit-value"


class FirewallLab(Lab):
    def diagnose_query(self, command):
        return self.query(command)


@pytest.fixture
def changing_reread(monkeypatch):
    """The extra show returns a different value or configuration header."""
    real = DeviceAccess.raw_snapshot

    def arrange(kind):
        def raw(access):
            text = real(access)
            if kind == "public configuration":
                return text.replace("config system global\n", (CAPTURES / "header.out").read_text()
                                    + "config system global\n", 1)
            return text.replace(FIXTURE_SECRET, "fixture-only-other-audit-value", 1)

        monkeypatch.setattr(DeviceAccess, "raw_snapshot", raw)

    return arrange


def test_port_bounce_audits_the_same_show_on_ha(tmp_path, changing_reread):
    switch = Switch("fg80-spare")
    switch.snapshot_extra += (CAPTURES / "ha.out").read_text().replace("<redacted-secret>", FIXTURE_SECRET).splitlines()
    runtime = switch_runtime(tmp_path, switch)
    # Retain the complete FortiOS audit path for this simulator, including the same capture boundary as DeviceAccess.
    wire = DeviceAccess.__new__(DeviceAccess)
    wire.device = runtime.config.devices["lab"]
    wire.credential = switch.credential
    wire.secret_tag_key = runtime.store.secret_tag_key()
    original = switch.snapshot
    wire._fortinet = lambda credential: nullcontext(None)
    wire._fortinet_read = lambda shell, command, seconds: SimpleNamespace(
        rc=0, stdout=(original() if command == "show" else "output : standard\n").encode())
    switch.secret_tag_key = wire.secret_tag_key
    switch.fortios_redaction_values = wire.fortios_redaction_values
    switch.snapshot = wire.snapshot
    switch.snapshot_for_audit = getattr(wire, "snapshot_for_audit", None)
    switch.raw_snapshot = lambda: wire.raw_snapshot()
    certify(runtime, switch, "lab")
    req, preview = prepare(runtime, switch, "port-bounce")
    changing_reread("secret attributes")
    result = apply(runtime, "port-bounce", req, preview)
    assert result["result"] == "confirmed", result
    assert FIXTURE_SECRET not in str(result)


def test_undo_preview_audits_the_snapshot_of_its_plan(lab, changing_reread):
    runtime = lab(FirewallLab())
    device = runtime.config.devices["lab"]
    runtime.config.devices["lab"] = replace(device, opt_in=(*device.opt_in, POLICY))
    keyed_enrollment(runtime)
    policy = {**STEP_POLICY, "changes": {**STEP_POLICY["changes"], "dstaddr": [STEP_ADDRESS["key"]]}}
    req = batch(STEP_ADDRESS, policy)
    preview = execute.preview(runtime, "lab", req)
    original = execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert original["result"] == "confirmed", original
    changing_reread("public configuration")
    ready = execute.preview_undo(runtime, original["change_id"], "remove the example policy and address")
    assert ready["result"] == "ready", ready
    assert [(step["table"], step["op"]) for step in ready["operations"]] == [(POLICY, "delete"), (ADDRESS, "delete")]


@pytest.mark.parametrize(("changed", "kind"), [
    ("public", "public configuration"),
    ("secret", "secret attributes"),
    ("both", "public configuration and secret attributes"),
    ("unreadable", "redaction failed"),
    ("already redacted", "redaction failed"),
])
def test_audit_mismatch_diagnostic_contains_only_the_class(changed, kind):
    raw = (CAPTURES / "ha.out").read_text().replace("<redacted-secret>", FIXTURE_SECRET)
    key = b"k" * 32
    captured = fortios_redact.public_text(raw, key)
    candidate = raw
    if changed in {"public", "both"}:
        candidate = candidate.replace("group-id 20", "group-id 21")
    if changed in {"secret", "both"}:
        candidate = candidate.replace(FIXTURE_SECRET, FIXTURE_SECRET + "-changed")
    if changed == "unreadable":
        candidate = candidate.removesuffix("end\n")
    if changed == "already redacted":
        candidate = captured
    with pytest.raises(Rejected) as caught:
        exec_fortios.audit_source(SimpleNamespace(secret_tag_key=key, fortios_redaction_values=()), captured,
                                  candidate)
    assert caught.value.reason_details == [{"code": "fortios_audit_snapshot_mismatch", "class": kind}]
    assert FIXTURE_SECRET not in str(caught.value)
