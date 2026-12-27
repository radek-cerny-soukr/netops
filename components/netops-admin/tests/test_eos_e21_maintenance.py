"""EOS model qualification in 1.0.16, restore preflight of an approved backup and the boot image
and reload plan. Plans only: nothing is sent to a switch (no restore and no reload in the lab)."""
from __future__ import annotations

from pathlib import Path

import pytest

from netops_admin import plugin_host
from netops_admin.errors import Rejected
from test_backup_eos import KEY, RUNNING, operator, wire  # noqa: F401 - pytest fixtures of the measured backup

backup_eos = plugin_host.family_layer("eos", "adapter.backup_eos")
eos_maintenance = plugin_host.family_layer("eos", "adapter.eos_maintenance")

FIXTURES = Path(__file__).parent / "fixtures" / "eos_e21_maintenance"
MEASURED = Path(__file__).parent / "fixtures" / "eos_4_36_1F"


def fixture(name, base=FIXTURES):
    return (base / name).read_text(encoding="utf-8")


IMAGE = "EOS-4.34.2F.swi"
SHA = fixture("published-sha512.txt").strip()


@pytest.mark.parametrize(("name", "base", "model", "version", "kind", "status"), [
    ("show-version.txt", MEASURED, "cEOSLab", "4.36.1F", "virtual", "tested"),
    ("show-version__dcs-7050sx3.txt", FIXTURES, "DCS-7050SX3-48YC8", "4.32.2F", "physical", "untested"),
    ("show-version__ccs-720xp.txt", FIXTURES, "CCS-720XP-48ZC2", "4.34.2F", "physical", "untested"),
])
def test_qualify_reports_class_and_support(name, base, model, version, kind, status):
    result = eos_maintenance.qualify(fixture(name, base))
    assert (result["model"], result["version"], result["class"]) == (model, version, kind)
    assert result["firmware_support"]["status"] == status
    assert result["verified_on_hardware"] is False
    assert bool(result["notes"]) == (kind == "physical")


def test_qualify_refuses_an_unreadable_identity():
    with pytest.raises(Rejected) as caught:
        eos_maintenance.qualify("Software image version: 4.36.1F\n")
    assert caught.value.reason_codes == ["eos_maintenance_identity_unreadable"]


def boot(**overrides):
    values = dict(boot_config=fixture("show-boot-config__doc.txt"), dir_flash=fixture("dir-flash__doc.txt"),
                  verify=fixture("verify-sha512__doc.txt"), unsaved=False)
    values.update(overrides)
    return eos_maintenance.boot_plan(values.pop("image", IMAGE), values.pop("sha", SHA), **values)


def test_boot_plan_names_commands_return_and_preconditions():
    plan = boot()
    assert plan["commands"] == ["configure terminal", "boot system flash:EOS-4.34.2F.swi", "end", "write memory"]
    assert plan["inverse"] == ["configure terminal", "boot system flash:EOS-4.32.2F.swi", "end", "write memory"]
    assert plan["reload"] == ["reload now"] and plan["executed_by_admin"] is False
    assert any("console" in item for item in plan["requires"])


@pytest.mark.parametrize(("overrides", "code"), [
    ({"unsaved": True}, "eos_restore_unsaved"),
    ({"image": "EOS-4.36.1F.swi"}, "eos_maintenance_image_missing"),
    ({"image": "EOS-4.32.2F.swi"}, "eos_maintenance_no_change"),
    ({"image": "../startup-config"}, "eos_maintenance_image_invalid"),
    ({"sha": "0" * 128}, "eos_maintenance_image_checksum"),
    ({"dir_flash": fixture("dir-flash__doc.txt").replace("EOS-4.32.2F.swi", "old.bin")},
     "eos_maintenance_no_return_image"),
    ({"boot_config": "Console speed: (not set)\n"}, "eos_maintenance_flash_unreadable"),
])
def test_boot_plan_refusals(overrides, code):
    with pytest.raises(Rejected) as caught:
        boot(**overrides)
    assert caught.value.reason_codes == [code]


def test_restore_preflight_of_an_encrypted_backup(wire, operator, tmp_path):  # noqa: F811
    directory, args, run = operator
    rc, plan = run(args)
    rc, done = run([*args, "--confirm", plan["plan_sha256"]])
    assert rc == 0 and done["result"] == "confirmed", done
    archive = directory / done["artifact"]
    running = RUNNING.decode("utf-8")
    path = {"management_addresses": ("203.0.113.254",)}
    # the measured backup holds no interface address (opaque fixture lines): the management path of Admin is not
    # proven unchanged, the plan is refused (the ready plan: test_eos_e21_guards, restore preflight)
    with pytest.raises(Rejected) as caught:
        backup_eos.restore_preflight(archive, running, (), unsaved=False, **path)
    assert caught.value.reason_codes == ["eos_restore_management_path"]
    with pytest.raises(Rejected) as caught:
        backup_eos.restore_preflight(archive, running, (), unsaved=True, **path)
    assert caught.value.reason_codes == ["eos_restore_unsaved"]
    changed = running.replace("interface Management0\n", "interface Management0\n   description other\n", 1)
    with pytest.raises(Rejected) as caught:
        backup_eos.restore_preflight(archive, changed, (), unsaved=False, **path)
    assert caught.value.reason_codes == ["eos_restore_management_path"]
    with pytest.raises(Rejected) as caught:
        backup_eos.restore_preflight(archive, running, ("admin",), unsaved=False, **path)
    assert caught.value.reason_codes == ["eos_restore_accounts_differ"]
    other = running.replace("EOS-4.36.1F-", "EOS-4.34.2F-", 1)
    with pytest.raises(Rejected) as caught:
        backup_eos.restore_preflight(archive, other, (), unsaved=False, **path)
    assert caught.value.reason_codes == ["eos_restore_identity_mismatch"]
