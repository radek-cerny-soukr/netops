"""ExtremeXOS restore (X36) and maintenance (X37) through the real modules on a model of the switch boot state.

The model answers the measured X440-G2 outputs (fixtures/exos_maintenance) and changes its state only by the real
lines (use configuration, use image, download image, reboot).  Every test compares the state of the model before and
after, independently of what the module reports.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path

import pytest
from fake_exos_maintenance import FakeExosBoot, fixture, saved_xml

from netops_admin import backup, backup_exos, exec_exos, execute, exos_maintenance, exos_restore, profiles
from netops_admin.config import DEFAULT_LIMITS, Config, Device
from netops_admin.errors import Rejected

NOW = datetime.datetime.now(datetime.timezone.utc)
CONSOLE = (NOW - datetime.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
STALE = (NOW - datetime.timedelta(hours=exos_maintenance.CONSOLE_HOURS + 1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_runtime(tmp_path, switch):
    config = Config(
        state_dir=str(tmp_path / "state"), audit_file=str(tmp_path / "audit" / "audit.jsonl"),
        export_status_file=None, notify=None, limits=dict(DEFAULT_LIMITS),
        devices={"sw": Device(
            name="sw", platform="exos", address="192.0.2.2", port=22,
            host_key_fingerprint="SHA256:" + "A" * 43, vault="/nonexistent/vault.json", credential="rw",
            check_credential="ro", firmware="33.7.1.6", safeguard_seconds=180, confirm_margin_seconds=45,
            protected={}, legacy_ssh="rsa-sha1", accounts=("admin", "netops-rw"),
        )},
    )
    return execute.Runtime(config, lambda _device: switch)


@pytest.fixture
def bench(tmp_path, monkeypatch):
    switch = FakeExosBoot()
    switch.files["e20-test.cfg"] = (list(switch.running) + ["configure vlan DATA description \"lab\""],
                                    saved_xml(marker="  "))
    monkeypatch.setattr(backup_exos, "read_saved", switch.read_saved)
    runtime = make_runtime(tmp_path, switch)
    return runtime, runtime.config.devices["sw"], switch


def boot(switch):
    """The independent state of the model: what a restart would boot and what runs."""
    return dict(selected=switch.config_selected, booted=switch.config_booted, image_selected=switch.image_selected,
                image_booted=switch.image_booted, slots=dict(switch.slots), running=list(switch.running),
                files=sorted(switch.files), boot_count=switch.boot_count)


def audit_events(runtime):
    path = Path(runtime.config.audit_file)
    if not path.exists():
        return []
    return list(map(json.loads, path.read_text().splitlines()))


def audit(runtime):
    return [(event["action"], event["status"]) for event in audit_events(runtime)
            if event["event"] == exos_maintenance.KIND]


# --- parsers on the measured outputs ---------------------------------------------------------------------------

def test_the_measured_show_switch_names_the_boot_state_and_both_partitions():
    state = exos_maintenance.switch_state(fixture("x440__show-switch.out"))
    assert state["system_type"] == "X440G2-12p-10G4"
    assert (state["image_selected"], state["image_booted"]) == ("primary", "primary")
    assert state["versions"] == {"primary": "33.7.1.6-patch1-11", "secondary": "32.6.2.68"}
    assert (state["config_selected"], state["config_booted"]) == ("site-a.cfg", "primary.cfg")
    assert state["next_reboot"] == "None scheduled"
    assert exos_maintenance.pending_restart(state) == ["configuration"]


def test_the_measured_image_list_file_list_and_free_space():
    rows = exos_maintenance.images(fixture("x440__show-version-images.out"))
    assert rows["primary"]["branch"] == "33.7.1.6-patch1-11"
    assert rows["secondary"] == {"card": "Switch", "version": "32.6.2.68", "file": "summitX-32.6.2.68.xos",
                                 "branch": "32.6.2.68"}
    listed, free = exos_maintenance.files(fixture("x440__ls.out"))
    assert {name for name in listed if name.endswith(".cfg")} == {"site-a.cfg", "before-reset.cfg", "primary.cfg"}
    assert free == 174964
    assert exos_maintenance.foreign_sessions(fixture("x440__show-session.out")) == 0


@pytest.mark.parametrize("cut", ["Config Selected", "Image Booted", "Secondary ver"])
def test_an_incomplete_show_switch_is_unreadable_not_guessed(cut):
    text = "\n".join(line for line in fixture("x440__show-switch.out").splitlines() if not line.startswith(cut))
    with pytest.raises(Rejected) as caught:
        exos_maintenance.switch_state(text)
    assert caught.value.reason_codes == ["exos_maintenance_unreadable"]


def test_an_image_list_with_one_partition_and_ls_without_free_space_are_unreadable():
    lines = fixture("x440__show-version-images.out").splitlines()
    with pytest.raises(Rejected):
        exos_maintenance.images("\n".join(line for line in lines if " secondary " not in line))
    with pytest.raises(Rejected):
        exos_maintenance.files("\n".join(line for line in fixture("x440__ls.out").splitlines()
                                          if "Available" not in line))


# --- E20.1 restore -----------------------------------------------------------------------------------------------

def test_restore_preview_verifies_the_file_compares_and_writes_nothing(bench):
    runtime, device, switch = bench
    before = boot(switch)
    result = exos_restore.run(runtime, device, "e20-test.cfg")
    assert result["result"] == "ready"
    assert result["saved"]["platform"] == "X440G2-12p-10G4"
    assert result["difference"] == {"changed_lines": 1, "lines": ['- configure vlan DATA description "lab"'],
                                    "identical": False}
    assert result["plan"]["commands"] == ["use configuration e20-test"]
    assert result["return"] == {"file": "site-a.cfg", "command": "use configuration site-a"}
    assert result["state"]["config_booted"] == "primary.cfg"
    assert result["firmware_support"]["status"] == "tested"
    assert switch.writes == [] and boot(switch) == before and audit(runtime) == []


def test_restore_selects_the_file_and_its_return_restores_the_state_before(bench):
    runtime, device, switch = bench
    before = boot(switch)
    preview = exos_restore.run(runtime, device, "e20-test.cfg")
    result = exos_restore.run(runtime, device, "e20-test.cfg", confirm=preview["plan_sha256"])
    assert result["result"] == "confirmed" and result["changed"] is True
    assert switch.writes == [["use configuration e20-test"]]
    after = boot(switch)
    assert after == {**before, "selected": "e20-test.cfg"}
    assert result["after"]["config_selected"] == "e20-test.cfg" and result["after"]["config_booted"] == "primary.cfg"
    assert result["after"]["config_selected"] != result["after"]["config_booted"]
    back = exos_restore.run(runtime, device, result["return"]["file"])
    assert back["plan"]["commands"] == ["use configuration site-a"]
    assert exos_restore.run(runtime, device, "site-a.cfg", confirm=back["plan_sha256"])["result"] == "confirmed"
    assert boot(switch) == before
    assert audit(runtime) == [("restore", "started"), ("restore", "confirmed")] * 2


def test_restore_of_the_selected_file_without_restart_changes_nothing(bench):
    runtime, device, switch = bench
    preview = exos_restore.run(runtime, device, "site-a.cfg")
    assert preview["plan"]["commands"] == [] and preview["return"] is None
    result = exos_restore.run(runtime, device, "site-a.cfg", confirm=preview["plan_sha256"])
    assert result["result"] == "confirmed" and result["changed"] is False and switch.writes == []


@pytest.mark.parametrize("change", ["order", "key", "binding", "mixed", "outside-ssh"])
def test_restore_preview_compares_ssh_user_key_content_independently_of_order(bench, monkeypatch, change):
    runtime, device, switch = bench
    fixtures = Path(__file__).parents[2] / "netops-core/tests/fixtures/exos-ssh-key-order"

    def diff(filename):
        text = (fixtures / filename).read_text().replace("startup.cfg", "site-a.cfg")
        if change == "key":
            return "\n".join(line.replace("0001=", "1111=") if line.startswith("+create") else line
                             for line in text.split("\n"))
        if change == "binding":
            return text.replace("+configure sshd2 user-key example-key01 add user operator01",
                                "+configure sshd2 user-key example-key01 add user operator04")
        return text

    original = diff("saved-diff.txt")
    if change == "outside-ssh":
        original = original.replace(" # Module exsshd configuration.\n # unrelated context\n",
                                    " # Module upm configuration.\n create upm profile first\n", 1)
    if change == "mixed":
        original += "@@ -12,0 +13 @@\n+create vlan DATA\n"
    monkeypatch.setattr(switch, "_difference", lambda _name: original)

    outcome = exos_restore.run(runtime, device, "site-a.cfg")["difference"]

    # redaction version 2 (§83): a user key is a public key, no secret value; the line stays as the switch printed it
    key01 = next(line[1:].strip() for line in diff("saved-diff.txt").split("\n")
                 if line.startswith("-create sshd2 user-key example-key01 "))
    expected = {
        "order": [],
        "key": ["- " + key01, "+ " + key01.replace("0001=", "1111=")],
        "binding": ["- configure sshd2 user-key example-key01 add user operator01",
                    "+ configure sshd2 user-key example-key01 add user operator04"],
        "mixed": ["+ create vlan DATA"],
        "outside-ssh": ["- " + key01,
                        "- configure sshd2 user-key example-key01 add user operator01",
                        "+ " + key01,
                        "+ configure sshd2 user-key example-key01 add user operator01"],
    }[change]
    assert outcome == {"changed_lines": len(expected), "lines": expected, "identical": not expected}
    assert not switch.writes


def test_restore_refuses_a_missing_file_another_model_and_a_different_backup(bench, tmp_path, monkeypatch):
    runtime, device, switch = bench
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "missing.cfg")
    assert caught.value.reason_codes == ["exos_restore_file_missing"]
    switch.files["other.cfg"] = (list(switch.running), saved_xml(platform="X435-8P-4S"))
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "other.cfg")
    assert caught.value.reason_codes == ["exos_restore_model_mismatch"]
    switch.files["broken.cfg"] = (list(switch.running), b"<?xml version=" + b"x" * 300)
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "broken.cfg")
    assert caught.value.reason_codes == ["exos_restore_file_invalid"]
    monkeypatch.setenv("NETOPS_BACKUP_KEY", "b0" * 32)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    name, *_ = backup._save(private, "exos-" + "0" * 32, switch.files["primary.cfg"][1], 3, backup._key(),
                            magic=backup_exos.MAGIC)
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "e20-test.cfg", backup=private / name)
    assert caught.value.reason_codes == ["exos_restore_backup_mismatch"]
    assert exos_restore.run(runtime, device, "primary.cfg", backup=private / name)["result"] == "ready"
    assert switch.writes == []


def test_restore_apply_needs_the_unchanged_preview(bench):
    runtime, device, switch = bench
    preview = exos_restore.run(runtime, device, "e20-test.cfg")
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "e20-test.cfg", confirm="0" * 64)
    assert caught.value.reason_codes == ["plan_changed"]
    switch.running.append("configure snmp sysName changed")
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "e20-test.cfg", confirm=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "e20-test.cfg", confirm="not-a-hash")
    assert caught.value.reason_codes == ["exos_restore_request_invalid"]
    assert switch.writes == []


def test_restore_is_refused_when_the_check_account_sees_another_boot_state(bench):
    runtime, device, switch = bench
    switch.check_override = lambda text: text.replace("Config Booted:    primary.cfg", "Config Booted:    site-a.cfg")
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "e20-test.cfg")
    assert caught.value.reason_codes == ["exos_maintenance_check_denied"]
    assert switch.writes == []


def test_a_refused_or_unverified_selection_is_unknown_never_confirmed(bench, monkeypatch):
    runtime, device, switch = bench
    preview = exos_restore.run(runtime, device, "e20-test.cfg")
    switch.refuse = 1
    result = exos_restore.run(runtime, device, "e20-test.cfg", confirm=preview["plan_sha256"])
    assert result["result"] == "unknown" and result["reason_codes"] == ["exos_maintenance_write_failed"]
    switch.refuse = None
    monkeypatch.setattr(switch, "apply", lambda steps, spec: len(steps))  # accepted, but the switch keeps its choice
    result = exos_restore.run(runtime, device, "e20-test.cfg", confirm=preview["plan_sha256"])
    assert result["result"] == "unknown" and result["reason_codes"] == ["exos_maintenance_readback_mismatch"]
    assert switch.config_selected == "site-a.cfg"
    assert audit(runtime)[-1] == ("restore", "unknown")


def test_a_read_timeout_has_its_own_code(bench):
    runtime, device, switch = bench
    switch.unreadable.add("show version images")
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "e20-test.cfg")
    assert caught.value.reason_codes == ["exos_maintenance_read_timeout"]


# stable IDs: STALE is derived from the current time, and an ID that differs between the collecting parent and a
# parallel engine worker made the worker collect a different set of tests
@pytest.mark.parametrize("console", [None, "yesterday", STALE], ids=["absent", "not-a-timestamp", "stale"])
def test_a_restart_without_a_proven_console_is_refused_before_any_read(bench, console):
    runtime, device, switch = bench
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "e20-test.cfg", restart=True, console_verified_at=console)
    assert caught.value.reason_codes == ["exos_console_unverified"]
    with pytest.raises(Rejected) as caught:
        exos_maintenance.run(runtime, device, "restart", console_verified_at=console)
    assert caught.value.reason_codes == ["exos_console_unverified"]
    assert switch.reads == [] and switch.writes == []


@pytest.mark.parametrize("setup, code", [
    (lambda s: setattr(s, "unsaved", True), "exos_maintenance_unsaved"),
    (lambda s: s.foreign_sessions.append("admin"), "exos_maintenance_sessions"),
    (lambda s: setattr(s, "next_reboot", "Wed Dec  2 23:00:00 2026"), "exos_maintenance_reboot_scheduled"),
])
def test_the_restart_preflight_refuses_unsaved_changes_sessions_and_a_scheduled_reboot(bench, setup, code):
    runtime, device, switch = bench
    setup(switch)
    before = boot(switch)
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "e20-test.cfg", restart=True, console_verified_at=CONSOLE)
    assert caught.value.reason_codes == [code]
    assert boot(switch) == before and switch.writes == []


def test_restore_with_restart_boots_the_file_and_status_shows_nothing_pending(bench):
    runtime, device, switch = bench
    before = boot(switch)
    preview = exos_restore.run(runtime, device, "e20-test.cfg", restart=True, console_verified_at=CONSOLE)
    assert preview["plan"]["restart"] is True and preview["plan"]["console_verified_at"] == CONSOLE
    result = exos_restore.run(runtime, device, "e20-test.cfg", restart=True, console_verified_at=CONSOLE,
                              confirm=preview["plan_sha256"])
    assert result["result"] == "restarting"
    assert switch.writes[0] == ["use configuration e20-test"] and switch.writes[1][0][:2] == ("ask", "reboot")
    assert boot(switch)["booted"] == "e20-test.cfg" and boot(switch)["boot_count"] == before["boot_count"] + 1
    assert switch.running == switch.files["e20-test.cfg"][0]
    status = exos_maintenance.run(runtime, device, "status")
    assert status["result"] == "read" and status["pending_restart"] == []
    assert status["state"]["boot_count"] == str(before["boot_count"] + 1)
    assert audit(runtime) == [("restore", "started"), ("restore", "confirmed"), ("restart", "started"),
                              ("restart", "restarting")]


def test_a_backup_of_the_x440_reports_the_base_release_match_apart_from_the_build(tmp_path, monkeypatch):
    """The saved X440 file names the base release (version="33.7.1.6" on 33.7.1.6-patch1-11, measured 2026-12-02).
    r1 reported that as tested, which also covered every other patch build of 33.7.1.6; r2 reports the base
    release match in firmware_release and keeps the build untested."""
    monkeypatch.setenv("NETOPS_BACKUP_KEY", "b0" * 32)
    monkeypatch.setenv("NETOPS_BACKUP_PASSWORD", "fixture-secret")
    monkeypatch.setattr(backup_exos.hostkey, "scan", lambda *args, **options: "192.0.2.2 ssh-rsa Zml4dHVyZQ==")
    monkeypatch.setattr(backup_exos, "read_exos_configuration", lambda *args, **options: saved_xml())
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    arguments = ("192.0.2.2", 22, "netops-rw", "SHA256:" + "d" * 43, "primary.cfg", private, 1)
    plan = backup_exos.run(*arguments, None, legacy="rsa-sha1")
    result = backup_exos.run(*arguments, plan["plan_sha256"], legacy="rsa-sha1")
    assert result["result"] == "confirmed"
    # r2 finding 7: the file names the base release only, so the build is not verified and never "tested"
    assert result["firmware_support"]["status"] == "untested"
    assert result["firmware_support"]["model"] == "X440G2-12p-10G4"
    assert result["firmware_release"] == {"source": "saved configuration version attribute",
                                          "base_release": "33.7.1.6", "build": None, "build_verified": False,
                                          "base_release_tested": True}


def test_a_restart_refused_after_the_boot_choice_reports_the_confirmed_choice(bench, monkeypatch):
    runtime, device, switch = bench
    preview = exos_restore.run(runtime, device, "e20-test.cfg", restart=True, console_verified_at=CONSOLE)
    original = switch.apply

    def apply(steps, spec):
        accepted = original(steps, spec)
        switch.foreign_sessions.append("admin")  # someone logs in between the boot choice and the restart
        return accepted

    monkeypatch.setattr(switch, "apply", apply)
    result = exos_restore.run(runtime, device, "e20-test.cfg", restart=True, console_verified_at=CONSOLE,
                              confirm=preview["plan_sha256"])
    # r2 finding 2: the requested restart did not happen, so the operation is incomplete, never confirmed
    assert result["result"] == "incomplete" and result["changed"] is True
    assert result["boot_choice"] == "confirmed" and result["after"]["config_selected"] == "e20-test.cfg"
    assert result["restart"] == "refused" and result["reason_codes"] == ["exos_maintenance_sessions"]
    assert switch.config_selected == "e20-test.cfg" and not switch.rebooted
    assert switch.writes == [["use configuration e20-test"]]
    assert audit(runtime)[-1] == ("restart", "refused")


def test_the_cli_does_not_report_a_restore_with_a_refused_restart_as_success(bench, monkeypatch, capsys):
    from netops_admin import cli, config as config_module

    runtime, device, switch = bench
    monkeypatch.setattr(config_module, "load_config", lambda _path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda _config, **_options: runtime)
    arguments = ["exos-restore", "--config", "c.json", "--device", "sw", "--file", "e20-test.cfg", "--restart",
                 "--console-verified-at", CONSOLE]
    assert cli.main(arguments) == 0
    preview = json.loads(capsys.readouterr().out)
    original = switch.apply

    def apply(steps, spec):
        accepted = original(steps, spec)
        switch.foreign_sessions.append("admin")
        return accepted

    monkeypatch.setattr(switch, "apply", apply)
    assert cli.main(arguments + ["--confirm", preview["plan_sha256"]]) == cli.EXIT_NOT_CONFIRMED
    printed = json.loads(capsys.readouterr().out)
    assert printed["result"] == "incomplete" and printed["restart"] == "refused"
    assert switch.config_selected == "e20-test.cfg" and not switch.rebooted


# --- E20.2 image and slot ----------------------------------------------------------------------------------------

def test_download_goes_into_the_partition_that_did_not_boot_and_is_read_back(bench):
    runtime, device, switch = bench
    before = boot(switch)
    preview = exos_maintenance.run(runtime, device, "download", server="192.0.2.50",
                                   image="summitX-33.7.1.6-patch1-11.xos", version="33.7.1.6-patch1-11")
    assert preview["plan"]["partition"] == "secondary"
    assert preview["firmware_support"]["status"] == "untested" and preview["firmware_support"]["tested_versions"] == []
    assert preview["plan"]["command"] == ("download image 192.0.2.50 summitX-33.7.1.6-patch1-11.xos vr VR-Mgmt "
                                          "secondary")
    assert switch.writes == []
    switch.download_installs = ("33.7.1.6", "patch1-11", "summitX-33.7.1.6-patch1-11.xos", "33.7.1.6-patch1-11")
    result = exos_maintenance.run(runtime, device, "download", server="192.0.2.50",
                                  image="summitX-33.7.1.6-patch1-11.xos", version="33.7.1.6-patch1-11",
                                  confirm=preview["plan_sha256"])
    assert result["result"] == "confirmed"
    after = boot(switch)
    assert after["slots"]["primary"] == before["slots"]["primary"]
    assert after["slots"]["secondary"][3] == "33.7.1.6-patch1-11"
    assert {k: v for k, v in after.items() if k != "slots"} == {k: v for k, v in before.items() if k != "slots"}


def test_a_download_that_installs_nothing_is_unknown(bench):
    runtime, device, switch = bench
    options = dict(server="192.0.2.50", image="summitX-33.7.1.6-patch1-11.xos", version="33.7.1.6-patch1-11")
    preview = exos_maintenance.run(runtime, device, "download", **options)
    result = exos_maintenance.run(runtime, device, "download", confirm=preview["plan_sha256"], **options)
    assert result["result"] == "unknown" and result["reason_codes"] == ["exos_maintenance_readback_mismatch"]


def test_download_refuses_the_same_version_little_space_bad_input_and_other_sessions(bench):
    runtime, device, switch = bench
    with pytest.raises(Rejected) as caught:
        exos_maintenance.run(runtime, device, "download", server="192.0.2.50", image="summitX-32.6.2.68.xos",
                             version="32.6.2.68")
    assert caught.value.reason_codes == ["exos_maintenance_no_change"]
    options = dict(server="192.0.2.50", image="summitX-33.7.1.6-patch1-11.xos", version="33.7.1.6-patch1-11")
    switch.free_kib = 10
    with pytest.raises(Rejected) as caught:
        exos_maintenance.run(runtime, device, "download", **options)
    assert caught.value.reason_codes == ["exos_maintenance_space"]
    switch.free_kib = 174964
    switch.foreign_sessions.append("admin")
    with pytest.raises(Rejected) as caught:
        exos_maintenance.run(runtime, device, "download", **options)
    assert caught.value.reason_codes == ["exos_maintenance_sessions"]
    for bad in (dict(options, image="image.bin"), dict(options, server="a b"), dict(options, vr="VR-x"),
                dict(options, version="latest")):
        with pytest.raises(Rejected) as caught:
            exos_maintenance.run(runtime, device, "download", **bad)
        assert caught.value.reason_codes == ["exos_maintenance_request_invalid"]
    assert switch.writes == []


def test_select_image_needs_the_console_and_reads_the_choice_back(bench):
    runtime, device, switch = bench
    with pytest.raises(Rejected) as caught:
        exos_maintenance.run(runtime, device, "select-image", partition="secondary")
    assert caught.value.reason_codes == ["exos_console_unverified"]
    with pytest.raises(Rejected) as caught:
        exos_maintenance.run(runtime, device, "select-image", partition="primary", console_verified_at=CONSOLE)
    assert caught.value.reason_codes == ["exos_maintenance_no_change"]
    before = boot(switch)
    preview = exos_maintenance.run(runtime, device, "select-image", partition="secondary", console_verified_at=CONSOLE)
    result = exos_maintenance.run(runtime, device, "select-image", partition="secondary", console_verified_at=CONSOLE,
                                  confirm=preview["plan_sha256"])
    assert preview["return"] == {"partition": "primary", "command": "use image primary"}
    assert result["result"] == "confirmed" and switch.writes == [["use image secondary"]]
    assert boot(switch) == {**before, "image_selected": "secondary"}
    # derived from the readback after the write (r2 finding 5), equal to a fresh status read
    assert result["pending_restart"] == ["image", "configuration"]
    assert result["after"]["image_selected"] != result["after"]["image_booted"]
    assert exos_maintenance.run(runtime, device, "status")["pending_restart"] == result["pending_restart"]


def test_restart_alone_is_restarting_and_never_confirmed(bench):
    runtime, device, switch = bench
    preview = exos_maintenance.run(runtime, device, "restart", console_verified_at=CONSOLE)
    assert preview["plan"]["command"] == "reboot"
    result = exos_maintenance.run(runtime, device, "restart", console_verified_at=CONSOLE,
                                  confirm=preview["plan_sha256"])
    assert result["result"] == "restarting" and switch.rebooted


# --- E20.3 registration --------------------------------------------------------------------------------------

def test_profile_plans_never_carry_a_maintenance_command():
    plan = {"table": "vlan", "commands": ["configure vlan DATA tag 10"], "inverse": ["reboot"],
            "predicted": {"before": {}, "after": {}}}
    with pytest.raises(Rejected) as caught:
        exec_exos.plan_prechecks(None, None, plan)
    assert caught.value.reason_codes == ["exos_maintenance_command"]
    for line in ("use configuration primary", "use image secondary", "download image 192.0.2.1 a.xos vr VR-Mgmt",
                 "rm primary.cfg", "unconfigure switch all", "Reboot"):
        assert exec_exos.maintenance_commands({"commands": [line]}) == [line]
    for line in ("configure vlan reboot tag 10", "create upm profile use", "configure rmon", "save configuration"):
        assert exec_exos.maintenance_commands({"commands": [line]}) == []


def test_the_registration_matches_the_modules_the_cli_and_the_documentation():
    from netops_admin import audit as audit_module, cli

    assert profiles.MAINTENANCE == {"exos": {"exos-restore": ("restore",),
                                             "exos-maintenance": exos_maintenance.ACTIONS}}
    assert set(exec_exos.MAINTENANCE_KINDS) == set(profiles.MAINTENANCE["exos"]) == set(profiles.MAINTENANCE_EVIDENCE)
    assert exos_maintenance.KIND in audit_module.EVENT_FIELDS
    with pytest.raises(SystemExit):
        cli.main(["exos-maintenance", "--config", "x", "--device", "sw", "--action", "reboot-now"])
    docs = Path(__file__).resolve().parents[3] / "docs" / "admin-configuration.md"
    if docs.is_file():
        text = docs.read_text(encoding="utf-8")
        for command in profiles.MAINTENANCE["exos"]:
            assert "admin %s" % command in text
        for action in exos_maintenance.ACTIONS:
            assert "`%s`" % action in text


def test_the_cli_previews_and_applies_with_the_hash(bench, monkeypatch, capsys):
    from netops_admin import cli, config as config_module

    runtime, device, switch = bench
    monkeypatch.setattr(config_module, "load_config", lambda _path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda _config, **_options: runtime)
    assert cli.main(["exos-restore", "--config", "c.json", "--device", "sw", "--file", "e20-test.cfg"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert cli.main(["exos-restore", "--config", "c.json", "--device", "sw", "--file", "e20-test.cfg",
                     "--confirm", preview["plan_sha256"]]) == 0
    assert json.loads(capsys.readouterr().out)["result"] == "confirmed"
    assert cli.main(["exos-maintenance", "--config", "c.json", "--device", "sw", "--action", "restart"]) == cli.EXIT_REJECTED
    assert json.loads(capsys.readouterr().out)["reason_codes"] == ["exos_console_unverified"]
    assert cli.main(["exos-maintenance", "--config", "c.json", "--device", "sw", "--action", "status"]) == 0
    assert json.loads(capsys.readouterr().out)["state"]["config_selected"] == "e20-test.cfg"


# --- r2: the interactive questions through the production transport ---------------------------------------------

def test_the_reboot_question_is_matched_by_the_transport_before_y_is_written(bench):
    runtime, device, switch = bench
    preview = exos_maintenance.run(runtime, device, "restart", console_verified_at=CONSOLE)
    result = exos_maintenance.run(runtime, device, "restart", console_verified_at=CONSOLE,
                                  confirm=preview["plan_sha256"])
    assert result["result"] == "restarting" and result["restart_sent"] is True
    assert switch.terminal_lines == ["reboot", "y"] and switch.rebooted
    assert audit(runtime) == [("restart", "started"), ("restart", "restarting")]


@pytest.mark.parametrize("cut, lines", [("before-question", ["reboot"]), ("before-answer", ["reboot"])])
def test_a_restart_whose_answer_y_was_not_written_is_never_restarting(bench, cut, lines):
    """r2 finding 1: the question shown (or not even that) without the written answer y is no restart."""
    runtime, device, switch = bench
    before = boot(switch)
    preview = exos_maintenance.run(runtime, device, "restart", console_verified_at=CONSOLE)
    switch.cut = cut
    result = exos_maintenance.run(runtime, device, "restart", console_verified_at=CONSOLE,
                                  confirm=preview["plan_sha256"])
    assert result["result"] == "unknown" and result["reason_codes"] == ["exos_maintenance_write_failed"]
    assert result["restart_sent"] is False and result["pending_restart"] is None
    assert result["pending_restart_before"] == ["configuration"]
    assert switch.terminal_lines == lines and not switch.rebooted and boot(switch) == before
    assert audit(runtime) == [("restart", "started"), ("restart", "unknown")]


def test_a_restore_restart_interrupted_after_the_question_is_unknown(bench):
    runtime, device, switch = bench
    preview = exos_restore.run(runtime, device, "e20-test.cfg", restart=True, console_verified_at=CONSOLE)
    switch.cut = "before-answer"
    result = exos_restore.run(runtime, device, "e20-test.cfg", restart=True, console_verified_at=CONSOLE,
                              confirm=preview["plan_sha256"])
    assert result["result"] == "unknown" and result["restart_sent"] is False
    assert result["boot_choice"] == "confirmed" and switch.config_selected == "e20-test.cfg"
    assert not switch.rebooted and switch.terminal_lines == ["use configuration e20-test", "reboot"]


@pytest.mark.parametrize("name", ["REBOOT_QUESTION", "INSTALL_QUESTION"])
def test_a_question_pattern_that_misses_the_switch_question_never_sends_the_answer(bench, monkeypatch, name):
    """The model does not interpret the steps: a pattern that does not match the printed question stops the
    transport before the answer y (r2 finding 6)."""
    runtime, device, switch = bench
    monkeypatch.setattr(exos_maintenance, name, __import__("re").compile(rb"Proceed with the operation\?"))
    if name == "REBOOT_QUESTION":
        options = dict(console_verified_at=CONSOLE)
        action = "restart"
    else:
        options = dict(server="192.0.2.50", image="summitX-33.7.1.6-patch1-11.xos", version="33.7.1.6-patch1-11")
        action = "download"
        switch.download_installs = ("33.7.1.6", "patch1-11", "summitX-33.7.1.6-patch1-11.xos", "33.7.1.6-patch1-11")
    before = boot(switch)
    preview = exos_maintenance.run(runtime, device, action, **options)
    result = exos_maintenance.run(runtime, device, action, confirm=preview["plan_sha256"], **options)
    assert result["result"] == "unknown" and result["reason_codes"] == ["exos_maintenance_write_failed"]
    assert "y" not in switch.terminal_lines and boot(switch) == before and not switch.rebooted


def test_a_download_answers_the_install_question_and_an_interruption_installs_nothing(bench):
    runtime, device, switch = bench
    options = dict(server="192.0.2.50", image="summitX-33.7.1.6-patch1-11.xos", version="33.7.1.6-patch1-11")
    switch.download_installs = ("33.7.1.6", "patch1-11", "summitX-33.7.1.6-patch1-11.xos", "33.7.1.6-patch1-11")
    before = boot(switch)
    preview = exos_maintenance.run(runtime, device, "download", **options)
    assert preview["return"] is None and "no direct return" in preview["return_note"]
    assert preview["plan"]["replaced"] == "32.6.2.68"
    switch.cut = "before-answer"
    result = exos_maintenance.run(runtime, device, "download", confirm=preview["plan_sha256"], **options)
    assert result["result"] == "unknown" and boot(switch) == before
    assert switch.terminal_lines == [preview["plan"]["command"]]
    switch.cut = None
    result = exos_maintenance.run(runtime, device, "download", confirm=preview["plan_sha256"], **options)
    assert result["result"] == "confirmed"
    assert switch.terminal_lines[-2:] == [preview["plan"]["command"], "y"]
    assert switch.slots["secondary"][3] == "33.7.1.6-patch1-11"


# --- r2: other sessions must be proven absent ----------------------------------------------------------------------

@pytest.mark.parametrize("answer", [
    lambda text: "",
    lambda text: "\n".join(text.splitlines()[:3]) + "\n",                  # header and rule, no row
    lambda text: text.replace("=" * 20, "-" * 20),                       # unknown table
    lambda text: text.replace("*5485", " 5485"),                         # no own session
    lambda text: text + "% Output truncated\n",                          # a line that is no session row
])
def test_an_unverifiable_session_list_stops_every_write_that_needs_no_other_session(bench, answer):
    runtime, device, switch = bench
    switch.session_override = answer
    with pytest.raises(Rejected) as caught:
        exos_maintenance.foreign_sessions(switch.answer("show session"))
    assert caught.value.reason_codes == ["exos_maintenance_unreadable"]
    for action, options in (("restart", dict(console_verified_at=CONSOLE)),
                            ("select-image", dict(partition="secondary", console_verified_at=CONSOLE)),
                            ("download", dict(server="192.0.2.50", image="summitX-33.7.1.6-patch1-11.xos",
                                              version="33.7.1.6-patch1-11"))):
        with pytest.raises(Rejected) as caught:
            exos_maintenance.run(runtime, device, action, **options)
        assert caught.value.reason_codes == ["exos_maintenance_unreadable"], action
    with pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "e20-test.cfg", restart=True, console_verified_at=CONSOLE)
    assert caught.value.reason_codes == ["exos_maintenance_unreadable"]
    assert switch.writes == []


def test_the_measured_session_list_counts_the_other_sessions():
    text = fixture("x440__show-session.out")
    assert exos_maintenance.foreign_sessions(text) == 0
    other = text.splitlines()[-1].replace("*5485", " 5486")
    assert exos_maintenance.foreign_sessions(text + other + "\n") == 1


# --- r2: the exact build of the download ---------------------------------------------------------------------------

def test_a_base_release_never_matches_a_patch_build_before_or_after_the_download(bench):
    runtime, device, switch = bench
    switch.slots["secondary"] = ("33.7.1.6", "patch1-11", "summitX-33.7.1.6-patch1-11.xos", "33.7.1.6-patch1-11")
    options = dict(server="192.0.2.50", image="summitX-33.7.1.6.xos", version="33.7.1.6")
    # the partition holds a patch build of 33.7.1.6, not 33.7.1.6: that is a change, not no_change
    preview = exos_maintenance.run(runtime, device, "download", **options)
    assert preview["result"] == "ready" and preview["plan"]["replaced"] == "33.7.1.6-patch1-11"
    # the switch installs another build than the approved one: never confirmed
    switch.download_installs = ("33.7.1.6", "patch1-12", "summitX-33.7.1.6-patch1-12.xos", "33.7.1.6-patch1-12")
    result = exos_maintenance.run(runtime, device, "download", confirm=preview["plan_sha256"], **options)
    assert result["result"] == "unknown" and result["reason_codes"] == ["exos_maintenance_readback_mismatch"]
    switch.slots["secondary"] = ("32.6.2.68", None, "summitX-32.6.2.68.xos", "32.6.2.68")
    options = dict(options, image="summitX-33.7.1.6-patch1-11.xos", version="33.7.1.6-patch1-11")
    preview = exos_maintenance.run(runtime, device, "download", **options)
    switch.download_installs = ("33.7.1.6", None, "summitX-33.7.1.6.xos", "33.7.1.6")
    result = exos_maintenance.run(runtime, device, "download", confirm=preview["plan_sha256"], **options)
    assert result["result"] == "unknown" and result["reason_codes"] == ["exos_maintenance_readback_mismatch"]


def test_a_download_that_changes_the_selected_image_is_never_confirmed(bench):
    runtime, device, switch = bench
    options = dict(server="192.0.2.50", image="summitX-33.7.1.6-patch1-11.xos", version="33.7.1.6-patch1-11")
    preview = exos_maintenance.run(runtime, device, "download", **options)
    switch.download_installs = ("33.7.1.6", "patch1-11", "summitX-33.7.1.6-patch1-11.xos", "33.7.1.6-patch1-11")
    switch.download_selects = True
    result = exos_maintenance.run(runtime, device, "download", confirm=preview["plan_sha256"], **options)
    assert result["result"] == "unknown" and result["reason_codes"] == ["exos_maintenance_readback_mismatch"]
    assert switch.image_selected == "secondary"  # the model changed it; Admin reports it instead of confirming


# --- r2: backup-exos never reports an unverified build as tested --------------------------------------------------

@pytest.mark.parametrize("version, model, status, verified, base_tested", [
    ("33.7.1.6", "X440G2-12p-10G4", "untested", False, True),          # measured: the file names the base only
    ("33.7.1.6-patch1-11", "X440G2-12p-10G4", "tested", True, True),   # a file that names the exact build
    ("33.7.1.6-patch1-12", "X440G2-12p-10G4", "untested", True, True),
    ("33.6.1.14", "EXOS-VM", "untested", False, True),
    ("33.7.1.6", "X435-8P-4S", "untested", False, False),
])
def test_backup_exos_keeps_a_base_release_match_apart_from_a_verified_build(version, model, status, verified,
                                                                            base_tested):
    support, release = backup_exos.firmware(version, model)
    assert support["status"] == status and support["device_version"] == version
    assert release["build_verified"] is verified and release["base_release_tested"] is base_tested
    assert release["base_release"] == version.split("-patch")[0]
    from netops_core import tested
    assert tested.valid(support)


# --- r4: the live restart (measured reboot dialogue) ---------------------------------------------------------------

def test_the_emulated_reboot_dialogue_is_the_measured_one():
    """REBOOT_TEXT and the echo of the answer are the bytes of the measured X440-G2 session (fixture)."""
    import fake_exos_maintenance as fake

    measured = (fake.FIXTURES / "x440__reboot-dialogue.out").read_bytes()
    assert measured == ("reboot\r\n\r" + fake.REBOOT_TEXT + fake.REBOOT_ANSWER_TEXT).encode()
    question, answer = measured.split(b"(y/N) ")
    assert exos_maintenance.REBOOT_QUESTION.search(question + b"(y/N) ")
    assert exos_maintenance.REBOOT_ANSWERED.search(answer)


def test_a_restart_keeps_the_session_open_after_the_measured_answer(bench):
    """Measured live: Admin closed the session right after writing y (0.6 s after the login) and the switch did not
    restart, yet Admin reported restarting.  The restart now waits for the echo "Yes" and keeps the session open."""
    runtime, device, switch = bench
    preview = exos_maintenance.run(runtime, device, "restart", console_verified_at=CONSOLE)
    # the restart was measured live on this build (r4): tested, like status and restore
    assert preview["firmware_support"]["status"] == "tested"
    result = exos_maintenance.run(runtime, device, "restart", console_verified_at=CONSOLE,
                                  confirm=preview["plan_sha256"])
    assert result["result"] == "restarting" and result["restart_sent"] is True
    assert switch.writes[-1] == exos_maintenance.restart_steps()
    assert switch.writes[-1][-1] == ("linger", exos_maintenance.REBOOT_LINGER_SECONDS)
    assert switch.terminal_lines == ["reboot", "y"] and switch.rebooted and switch.boot_count == 54


def test_a_session_closed_right_after_the_answer_does_not_restart_the_emulated_switch(bench):
    """The emulator follows the measurement: the former steps (question, raw y, close) leave the switch running."""
    _runtime, _device, switch = bench
    spec = exos_maintenance._spec(switch)
    accepted = switch.apply([("ask", "reboot", exos_maintenance.REBOOT_QUESTION), ("raw", "y")], spec)
    assert accepted == 2 and switch.terminal_lines == ["reboot", "y"] and not switch.rebooted


@pytest.mark.parametrize("restore", [False, True])
@pytest.mark.parametrize(("echo", "reboot", "session_end", "expected"), [
    (True, True, "disconnected", "restarting"),
    (True, True, "keepalive", "restarting"),
    (True, False, "timeout", "unknown"),
    (False, True, "disconnected", "unknown"),
    (True, False, "terminal", "unknown"),
])
def test_restart_requires_both_the_answer_echo_and_peer_disconnect(bench, restore, echo, reboot, session_end, expected):
    runtime, device, switch = bench
    before = exos_maintenance.run(runtime, device, "status")["state"]["boot_count"]
    switch.reboot_echo, switch.reboot_occurs, switch.reboot_session_end = echo, reboot, session_end
    options = dict(console_verified_at=CONSOLE)
    if restore:
        run, target = exos_restore.run, "site-a.cfg"
        options["restart"] = True
    else:
        run, target = exos_maintenance.run, "restart"
    preview = run(runtime, device, target, **options)
    result = run(runtime, device, target, confirm=preview["plan_sha256"], **options)
    assert result["result"] == expected
    assert result["reboot_answer_acknowledged"] is echo
    assert result["restart_sent"] is echo
    assert switch.terminal_lines == ["reboot", "y"]
    assert switch.rebooted is reboot
    assert result["state"]["boot_count"] == before
    after = exos_maintenance.run(runtime, device, "status")["state"]["boot_count"]
    assert int(after) == int(before) + int(reboot)
    code = "exos_maintenance_write_failed" if expected == "unknown" else None
    if expected == "unknown":
        assert result["reason_codes"] == [code]
        assert "admin exos-maintenance --action status" in result["message"] and "Boot Count" in result["message"]
    events = audit_events(runtime)
    for kind in (["exos-maintenance", "exos-restore"] if restore else ["exos-maintenance"]):
        started, finished = [event for event in events if event["event"] == kind]
        assert started["status"] == "started" and finished["status"] == expected
        assert started["plan_sha256"] == finished["plan_sha256"] == preview["plan_sha256"]
        assert finished["error_code"] == code and finished["reboot_answer_acknowledged"] is echo


def test_restore_restart_confirmation_expires_after_the_boot_count_changes(bench):
    runtime, device, switch = bench
    options = dict(restart=True, console_verified_at=CONSOLE)
    preview = exos_restore.run(runtime, device, "site-a.cfg", **options)
    switch.boot_count += 1
    with pytest.raises(Rejected) as refused:
        exos_restore.run(runtime, device, "site-a.cfg", confirm=preview["plan_sha256"], **options)
    assert refused.value.reason_codes == ["plan_changed"]
    assert not switch.terminal_lines and not audit_events(runtime)


def test_a_restore_restart_keeps_the_session_open_and_boots_the_chosen_file(bench):
    runtime, device, switch = bench
    options = dict(restart=True, console_verified_at=CONSOLE)
    preview = exos_restore.run(runtime, device, "e20-test.cfg", **options)
    result = exos_restore.run(runtime, device, "e20-test.cfg", confirm=preview["plan_sha256"], **options)
    assert result["result"] == "restarting" and result["restart_sent"] is True and result["boot_choice"] == "confirmed"
    assert switch.writes[-1] == exos_maintenance.restart_steps()
    assert switch.rebooted and switch.config_booted == "e20-test.cfg"


@pytest.mark.parametrize("restore", [False, True])
@pytest.mark.parametrize("reboot", [False, True])
def test_cli_reports_restart_wait_on_stderr_and_keeps_stdout_json(bench, monkeypatch, capsys, restore, reboot):
    from netops_admin import cli, config as config_module

    runtime, _device, switch = bench
    monkeypatch.setattr(config_module, "load_config", lambda _path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda _config, **_options: runtime)
    switch.reboot_occurs = reboot
    switch.reboot_session_end = "disconnected" if reboot else "timeout"
    common = ["--config", "c.json", "--device", "sw", "--console-verified-at", CONSOLE]
    arguments = (["exos-restore", "--file", "site-a.cfg", "--restart"] if restore
                 else ["exos-maintenance", "--action", "restart"]) + common
    assert cli.main(arguments) == 0
    preview = capsys.readouterr()
    assert preview.err == ""
    digest = json.loads(preview.out)["plan_sha256"]

    expected_rc = cli.EXIT_NOT_CONFIRMED if reboot else cli.EXIT_UNKNOWN
    assert cli.main(arguments + ["--confirm", digest]) == expected_rc
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert result["result"] == ("restarting" if reboot else "unknown")
    assert result["reboot_answer_acknowledged"] is True
    updates = captured.err.splitlines()
    elapsed = [0, 30, 60, 90, 120] if reboot else list(range(0, 240, 30))
    assert updates == [f"Waiting for the switch to disconnect after reboot ({second}/240 s)."
                       for second in elapsed]


# --- Switch Engine 33.7.1.6-patch1-32 (1.0.19) ------------------------------------------------------------------
# Core lists 33.7.1.6-patch1-32 on the 5320-48T-8XE and 4220-12P-4X as a verified build (live ssh_read, config_read,
# config_diff, Admin profiles of 2026-12-06), so the connection carries no firmware warning there. Maintenance, restore
# and the saved-file backup were never run on Switch Engine: their own firmware_support stays untested.

SWITCH_ENGINE = ("5320-48T-8XE-SwitchEngine", "4220-12P-4X-SwitchEngine")


@pytest.mark.parametrize("model", SWITCH_ENGINE)
def test_maintenance_and_restore_on_switch_engine_patch1_32_stay_untested(bench, model):
    runtime, device, switch = bench
    switch.system_type = model
    switch.slots["primary"] = ("33.7.1.6", "patch1-32", "summitlite_arm-33.7.1.6-patch1-32.xos", "33.7.1.6-patch1-32")
    for name in ("primary.cfg", "site-a.cfg", "e20-test.cfg"):
        lines, _xml = switch.files[name]
        switch.files[name] = (lines, saved_xml(platform=model, marker=" " if name == "site-a.cfg" else
                                               "  " if name == "e20-test.cfg" else ""))
    status = exos_maintenance.run(runtime, device, "status")
    assert status["result"] == "read" and status["state"]["running"] == "33.7.1.6-patch1-32"
    support = status["firmware_support"]
    assert (support["status"], support["model"], support["device_version"]) == (
        "untested", model, "33.7.1.6-patch1-32")
    assert support["tested_versions"] == ["X440G2-12p-10G4 33.7.1.6-patch1-11"]
    restore = exos_restore.run(runtime, device, "e20-test.cfg")
    assert restore["result"] == "ready"
    assert restore["firmware_support"] == support
    assert switch.writes == []


@pytest.mark.parametrize("model", SWITCH_ENGINE)
@pytest.mark.parametrize("version", ["33.7.1.6", "33.7.1.6-patch1-32"])
def test_a_backup_of_switch_engine_patch1_32_stays_untested(tmp_path, monkeypatch, model, version):
    monkeypatch.setenv("NETOPS_BACKUP_KEY", "b0" * 32)
    monkeypatch.setenv("NETOPS_BACKUP_PASSWORD", "fixture-secret")
    monkeypatch.setattr(backup_exos.hostkey, "scan", lambda *args, **options: "192.0.2.2 ssh-rsa Zml4dHVyZQ==")
    saved = saved_xml(platform=model).replace(b'version="33.7.1.6"', b'version="%s"' % version.encode())
    monkeypatch.setattr(backup_exos, "read_exos_configuration", lambda *args, **options: saved)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    arguments = ("192.0.2.2", 22, "netops-rw", "SHA256:" + "d" * 43, "primary.cfg", private, 1)
    plan = backup_exos.run(*arguments, None, legacy="rsa-sha1")
    result = backup_exos.run(*arguments, plan["plan_sha256"], legacy="rsa-sha1")
    assert result["result"] == "confirmed"
    support = result["firmware_support"]
    assert (support["status"], support["model"], support["device_version"]) == ("untested", model, version)
    assert support["tested_versions"] == ["EXOS-VM 33.6.1.14", "X440G2-12p-10G4 33.7.1.6-patch1-11"]
    assert result["firmware_release"]["base_release_tested"] is False
