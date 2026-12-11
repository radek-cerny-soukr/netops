"""Upgrade from 1.0.20: a valid enrollment of 1.0.20 serves the next prepared write without a new enrollment.

Real path: the state files in fixtures/upgrade_1_0_20 were written by Admin 1.0.20 itself (make_fixture.py,
PROVENANCE.md): enrollments with and without notify metadata (null), a scoped FortiSwitch enrollment, journal records
whose notification is sent, failed, sending, pending or not-configured, and changesets. Each test restores one state
unchanged into the runtime of the current Admin and runs the operator CLI (cli.main) against the simulated device.

The release adds and changes profile files: 1.0.21 changes fortios-ipsec-phase2-interface.json (G2) and adds
exos-stpd-vlan-port.json (G3), declared in PROFILE_CHANGES. The enrollment of 1.0.20 binds the frozen 1.0.20 profile
manifest (enrollment_1_0_20.PROFILES), and only the changes the release declares are accepted; every other part of
the binding must be unchanged. The tests run with the shipped profile files; ADDED stands for one more profile on top
of them, declared or not, to show that an undeclared or different profile still requires a new enrollment.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json

import pytest
from upgrade_1_0_20_support import (CHANGESET, NOTIFY, bounce, changeset_lab, fortios_runtime, load_state,
                                    preview_and_apply, restore_fortios, restore_state, run_cli, scoped_switch, undo,
                                    write_request)

from netops_admin import cli, config, enrollment, enrollment_1_0_20
from netops_admin.cli import main

ADDED = "fortios-upgrade-test-added.json"
ADDED_DIGEST = hashlib.sha256(b'{"profile": "added after 1.0.20 by this test"}\n').hexdigest()
SHIPPED = enrollment.profile_manifest()
SHIPPED_CHANGES = dict(enrollment_1_0_20.PROFILE_CHANGES)


def sent(_record):
    return "sent"


def profiles(monkeypatch, *, added=True, declared=True, declared_digest=ADDED_DIGEST, removed=None):
    """The profile files of this release plus ADDED, and the changes the release declares against 1.0.20 (the
    shipped ones and ADDED)."""
    manifest = dict(SHIPPED)
    if added:
        manifest[ADDED] = ADDED_DIGEST
    if removed is not None:
        del manifest[removed]
    monkeypatch.setattr(enrollment, "profile_manifest", lambda: dict(manifest))
    monkeypatch.setattr(enrollment_1_0_20, "PROFILE_CHANGES",
                        {**SHIPPED_CHANGES, **({ADDED: declared_digest} if declared else {})})


def upgraded(tmp_path, name, *, notify=NOTIFY, notifier=sent):
    document = load_state(name)
    device, runtime = fortios_runtime(tmp_path, notify=notify, notifier=notifier)
    restore_state(runtime, document)
    restore_fortios(device, document["device"])
    return document, device, runtime


def transferred_events(runtime):
    with open(runtime.config.audit_file) as stream:
        return [event for event in map(json.loads, stream) if event.get("action") == "enrollment_transferred"]


def test_the_frozen_manifest_is_the_profile_set_of_1_0_20():
    """The frozen manifest gives the profile digest of the released 1.0.18 to 1.0.20 (test_admin_gate golden)."""
    from test_admin_gate import GOLDEN_PROFILES_1018, _map_digest

    bound = {name: digest for name, digest in enrollment_1_0_20.PROFILES.items()
             if not name.startswith(("fabric-engine-", "ruckus-zoneflex-"))}
    assert _map_digest(bound) == GOLDEN_PROFILES_1018


def test_the_declared_profile_changes_are_exactly_the_shipped_ones():
    """Every profile file this release adds or changes against 1.0.20 is declared, and nothing else is."""
    changed = {name: digest for name, digest in SHIPPED.items() if enrollment_1_0_20.PROFILES.get(name) != digest}
    assert changed == enrollment_1_0_20.PROFILE_CHANGES
    assert set(enrollment_1_0_20.PROFILES) <= set(SHIPPED)


def test_the_shipped_profile_changes_of_1_0_21_are_transferable():
    """The final profiles of G2 and G3 are declared, and with them an enrollment of 1.0.20 may be transferred."""
    assert set(SHIPPED_CHANGES) == {"fortios-ipsec-phase2-interface.json", "exos-stpd-vlan-port.json"}
    assert "exos-stpd-vlan-port.json" not in enrollment_1_0_20.PROFILES
    assert enrollment.transferable_profiles() == enrollment_1_0_20.PROFILES


@pytest.mark.parametrize("added", [True, False])
def test_an_enrollment_of_1_0_20_with_ntfy_serves_the_next_write_and_its_undo(tmp_path, monkeypatch, capsys, added):
    document, device, runtime = upgraded(tmp_path, "ntfy-clean")
    if added:
        profiles(monkeypatch)
    # without ADDED: the shipped profile files and declarations of 1.0.21 as they are (no monkeypatch)
    before = runtime.store.enrollment("lab")
    code, report = run_cli(monkeypatch, capsys, runtime, "doctor", "--device", "lab")
    assert code == 0 and report["ready"] is True, report
    assert runtime.store.enrollment("lab") == before, "doctor must not rebind"
    code, preview, applied = preview_and_apply(monkeypatch, capsys, runtime, tmp_path)
    assert code == 0 and applied["result"] == "confirmed" and applied["notification"] == "sent", (preview, applied)
    assert "g7-after" in device.addresses
    after = runtime.store.enrollment("lab")
    # the identity of the enrollment of 1.0.20 is kept; only the binding moves to the current profiles
    assert {key: value for key, value in after.items() if key != "binding"} == \
        {key: value for key, value in before.items() if key != "binding"}
    current = enrollment.binding(runtime.config.devices["lab"], after_accounts(runtime, device), before["firmware"],
                                 runtime.config)
    assert after["binding"] == current
    # the profiles of 1.0.21 differ from 1.0.20 (G2, G3), so the binding always moves, once
    assert after["binding"] != before["binding"]
    assert len(transferred_events(runtime)) == 1
    code, returned = undo(monkeypatch, capsys, runtime, applied["change_id"])
    assert code == 0 and returned["result"] == "confirmed" and "g7-after" not in device.addresses, returned
    assert len(transferred_events(runtime)) == 1


def after_accounts(runtime, device):
    from netops_admin import admin_accounts, execute

    return admin_accounts.observe(runtime, execute._adapter("fortios"), device, runtime.config.devices["lab"],
                                  device.snapshot())


@pytest.mark.parametrize("change", ["undeclared", "shipped-undeclared", "other-digest", "removed", "device",
                                    "notify-removed", "notify-server"])
def test_a_changed_binding_still_requires_a_new_enrollment(tmp_path, monkeypatch, capsys, change):
    document, device, runtime = upgraded(tmp_path, "ntfy-clean")
    if change == "undeclared":
        profiles(monkeypatch, declared=False)
    elif change == "shipped-undeclared":
        # the shipped profile files of 1.0.21 without their declaration
        monkeypatch.setattr(enrollment_1_0_20, "PROFILE_CHANGES", {})
    elif change == "other-digest":
        profiles(monkeypatch, declared_digest="0" * 64)
    elif change == "removed":
        profiles(monkeypatch, removed="fortios-firewall-address.json")
    else:
        profiles(monkeypatch)
        if change == "device":
            lab = dataclasses.replace(runtime.config.devices["lab"], safeguard_seconds=240)
            runtime.config = dataclasses.replace(runtime.config, devices={"lab": lab})
        elif change == "notify-removed":
            runtime.config = dataclasses.replace(runtime.config, notify=None)
            runtime.notifier = None
        else:
            runtime.config = dataclasses.replace(runtime.config,
                                                 notify=dataclasses.replace(NOTIFY, server="https://other.example.test"))
    before = runtime.store.enrollment("lab")
    blocks = len(device.applied_blocks)
    code, preview, applied = preview_and_apply(monkeypatch, capsys, runtime, tmp_path)
    assert applied is None and preview["result"] == "rejected" and "enrollment_required" in preview["reason_codes"]
    path = write_request(tmp_path, "g7-after", "192.0.2.41/32", "req-g7-after-1")
    code, refused = run_cli(monkeypatch, capsys, runtime, "apply", "--device", "lab", "--request", str(path),
                            "--expect-plan-sha256", "f" * 64)
    assert code != 0 and "enrollment_required" in refused.get("reason_codes", []), refused
    assert len(device.applied_blocks) == blocks and "g7-after" not in device.addresses
    assert runtime.store.enrollment("lab") == before and transferred_events(runtime) == []


@pytest.mark.parametrize("name", ["ntfy-failed", "ntfy-sending", "ntfy-pending"])
def test_an_undelivered_notification_of_1_0_20_still_blocks_until_it_is_delivered(tmp_path, monkeypatch, capsys,
                                                                                  name):
    document, device, runtime = upgraded(tmp_path, name)
    profiles(monkeypatch)
    change = document["change_id"]
    assert runtime.store.operation(change)["notification"] == name.removeprefix("ntfy-")
    code, report = run_cli(monkeypatch, capsys, runtime, "doctor", "--device", "lab")
    state = next(check for check in report["checks"] if check["check"] == "device state")
    assert code != 0 and state["reason_codes"] == ["notification_pending"], report
    blocks = len(device.applied_blocks)
    path = write_request(tmp_path, "g7-after", "192.0.2.41/32", "req-g7-after-1")
    code, refused = run_cli(monkeypatch, capsys, runtime, "apply", "--device", "lab", "--request", str(path),
                            "--expect-plan-sha256", "f" * 64)
    assert "notification_pending" in refused["reason_codes"] and len(device.applied_blocks) == blocks, refused
    code, retried = run_cli(monkeypatch, capsys, runtime, "notify-retry", "--change-id", change)
    assert code == 0 and retried["notification"] == "sent", retried
    code, preview, applied = preview_and_apply(monkeypatch, capsys, runtime, tmp_path, request_id="req-g7-after-2")
    assert code == 0 and applied["result"] == "confirmed" and applied["notification"] == "sent", (preview, applied)
    assert len(transferred_events(runtime)) == 1


def test_an_enrollment_of_1_0_20_without_notify_metadata_writes_with_notification_not_required(
        tmp_path, monkeypatch, capsys):
    document, device, runtime = upgraded(tmp_path, "notify-null", notify=None, notifier=None)
    profiles(monkeypatch)
    assert runtime.store.operation(document["change_id"])["notification"] == "not-configured"
    code, report = run_cli(monkeypatch, capsys, runtime, "doctor", "--device", "lab")
    checks = {check["check"]: check for check in report["checks"]}
    assert code == 0 and report["ready"] is True and checks["notification"]["status"] == "ok", report
    code, preview, applied = preview_and_apply(monkeypatch, capsys, runtime, tmp_path)
    assert code == 0 and applied["result"] == "confirmed" and applied["notification"] == "not-required", applied
    assert len(transferred_events(runtime)) == 1
    code, returned = undo(monkeypatch, capsys, runtime, applied["change_id"])
    assert code == 0 and returned["result"] == "confirmed" and returned["notification"] == "not-required"


def scoped(tmp_path, monkeypatch):
    switch, runtime = scoped_switch(tmp_path, notifier=sent)
    restore_state(runtime, load_state("scoped"))
    profiles(monkeypatch)
    return switch, runtime


def test_a_scoped_enrollment_of_1_0_20_serves_the_next_port_bounce(tmp_path, monkeypatch, capsys):
    switch, runtime = scoped(tmp_path, monkeypatch)
    before = runtime.store.enrollment("lab", oneshot=True)
    code, report = run_cli(monkeypatch, capsys, runtime, "doctor", "--device", "lab", "--oneshot")
    assert code == 0 and report["ready"] is True, [check for check in report["checks"] if check["status"] != "ok"]
    applied = bounce(monkeypatch, capsys, runtime, switch, "req-g7-bounce-1")
    assert applied["result"] == "confirmed", applied
    after = runtime.store.enrollment("lab", oneshot=True)
    assert after["binding"] != before["binding"]
    assert {key: value for key, value in after.items() if key != "binding"} == \
        {key: value for key, value in before.items() if key != "binding"}
    assert runtime.store.enrollment("lab") is None and len(transferred_events(runtime)) == 1
    assert bounce(monkeypatch, capsys, runtime, switch, "req-g7-bounce-2")["result"] == "confirmed"
    assert len(transferred_events(runtime)) == 1


@pytest.mark.parametrize("change", ["device", "check-login"])
def test_a_scoped_enrollment_of_1_0_20_requires_the_whole_outer_digest(tmp_path, monkeypatch, capsys, change):
    """A changed inner binding (a device field) or a changed part of the scoped evidence outside it (the login of the
    check account) both refuse."""
    switch, runtime = scoped(tmp_path, monkeypatch)
    if change == "device":
        lab = dataclasses.replace(runtime.config.devices["lab"], confirm_margin_seconds=50)
        runtime.config = dataclasses.replace(runtime.config, devices={"lab": lab})
    else:
        switch.check_credential.login = "netops-check2"
    before = runtime.store.enrollment("lab", oneshot=True)
    refused = bounce(monkeypatch, capsys, runtime, switch, "req-g7-bounce-1")
    assert refused["result"] == "rejected" and "enrollment_required" in refused["reason_codes"], refused
    assert not switch.applied_blocks and runtime.store.enrollment("lab", oneshot=True) == before


def changeset_cli(monkeypatch, capsys, runtime, *arguments):
    monkeypatch.setattr(config, "load_config", lambda _path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda _config, **_options: runtime)
    code = main(["changeset", *arguments, "--config", "admin.json"], require_export=False)
    return code, json.loads(capsys.readouterr().out)


def upgraded_changeset(tmp_path, name, notify, notifier):
    document = load_state(name)
    fakes, runtime = changeset_lab(tmp_path, notify, notifier)
    restore_state(runtime, document)
    for fake_name, fake in fakes.items():
        restore_fortios(fake, document["devices"][fake_name])
    return document, fakes, runtime


def changeset_undo(monkeypatch, capsys, runtime):
    code, preview = changeset_cli(monkeypatch, capsys, runtime, "undo", CHANGESET["changeset_id"], "--reason",
                                  "return the lab hosts", "--preview")
    if preview["result"] != "ready":
        return preview, None
    code, returned = changeset_cli(monkeypatch, capsys, runtime, "undo", CHANGESET["changeset_id"], "--reason",
                                   "return the lab hosts", "--expect-changeset-undo-sha256",
                                   preview["changeset_undo_sha256"])
    return preview, returned


def test_a_changeset_of_1_0_20_without_notification_returns_and_a_new_one_applies(tmp_path, monkeypatch, capsys):
    document, fakes, runtime = upgraded_changeset(tmp_path, "changeset-not-configured", NOTIFY, None)
    profiles(monkeypatch)
    assert {record["notification"] for record in runtime.store.records()} == {"not-configured"}
    preview, returned = changeset_undo(monkeypatch, capsys, runtime)
    assert returned is not None and returned["result"] == "reverted", (preview, returned)
    assert all("g7-cs-host" not in fake.addresses for fake in fakes.values())
    following = dict(CHANGESET, changeset_id="g7-after-upgrade")
    path = tmp_path / "changeset.json"
    path.write_text(json.dumps(following))
    code, approved = changeset_cli(monkeypatch, capsys, runtime, "preview", str(path))
    assert approved["result"] == "ready", approved
    code, applied = changeset_cli(monkeypatch, capsys, runtime, "apply", str(path), "--expect-changeset-sha256",
                                  approved["changeset_sha256"])
    assert code == 0 and applied["result"] == "confirmed", applied
    assert [step["notification"] for step in applied["steps"]] == ["not-required", "not-required"]
    assert len(transferred_events(runtime)) == 2


def test_a_stopped_changeset_of_1_0_20_waits_for_its_notification(tmp_path, monkeypatch, capsys):
    document, fakes, runtime = upgraded_changeset(tmp_path, "changeset-failed", NOTIFY, sent)
    profiles(monkeypatch)
    preview, returned = changeset_undo(monkeypatch, capsys, runtime)
    assert returned is None and preview["manual_steps"][0]["code"] == "notification_pending", preview
    code, retried = run_cli(monkeypatch, capsys, runtime, "notify-retry", "--change-id", document["change_id"])
    assert retried["notification"] == "sent"
    preview, returned = changeset_undo(monkeypatch, capsys, runtime)
    assert returned is not None and returned["result"] == "reverted", (preview, returned)
    assert "g7-cs-host" not in fakes["lab"].addresses and "g7-cs-host" not in fakes["lab3"].addresses
