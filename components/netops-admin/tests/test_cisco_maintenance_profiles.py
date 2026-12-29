"""Plan, write and restore Cisco maintenance and wireless changes in a CLI model."""
from dataclasses import replace
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from conftest import request_bytes
from enrollment_helpers import certify
from fake_cisco_routing import FakeCiscoRouting
from fake_ios import FakeIos
from fake_nxos import FakeNxos
from netops_admin import engine, execute, plugin_host, prediction, profiles
from netops_admin.access import AccessError, DeviceAccess, SSHConnectionRefused, TransportSSHConnectionRefused
from netops_admin.errors import Rejected
from netops_admin.request import parse_request
from netops_core import api, ssh
from test_ios import make_runtime
from test_nxos import make_runtime as make_nxos_runtime

cisco_maintenance = plugin_host.cisco_layer("adapter.cisco_maintenance")
cisco_restore = plugin_host.cisco_layer("adapter.cisco_restore")
iosxe_wlc_profiles = plugin_host.cisco_layer("plan.iosxe_wlc_profiles")


class ConfigModel(FakeCiscoRouting):
    def apply(self, commands):
        interactive = []
        for command in commands:
            if re.fullmatch(r"wlan \S+", command):
                candidates = [path[0] for path in self.config() if len(path) == 1 and path[0].startswith(command + " ")]
                assert len(candidates) == 1
                command = candidates[0]
            interactive.append(command)
        return super().apply(interactive)

    def _mode(self, context, line):
        if not context and re.fullmatch(
                r"dot11 ssid \S+|wlan \S+ \d+ \S+|wireless (?:profile policy|tag policy) \S+|"
                r"ap (?:[0-9a-f.]+|dot11 \S+ rf-profile \S+)", line):
            return True
        return super()._mode(context, line)

    def _write(self, context, line):
        if not context and line == "no boot system":
            self.lines = [line for line in self.lines if not line.startswith("boot system ")]
        elif not context and line.startswith("boot system "):
            self._insert(context, line, self._index())
        else:
            super()._write(context, line)

    @staticmethod
    def _setting(context, line):
        if not context:
            if re.match(r"boot (?:system|nxos) ", line):
                return re.compile(r"boot (?:system|nxos) ")
            if line.startswith("feature "):
                return re.compile(re.escape(line) + "$")
        if context:
            if match := re.fullmatch(r"channel (?:add|remove) (\d+)", line):
                return re.compile(r"channel (?:add|remove) " + match[1] + "$")
            if match := re.match(r"(wlan \S+ policy|vlan|policy-tag|site-tag|rf-tag|"
                                 r"channel chan-width|tx-power min|tx-power max) ", line):
                return re.compile(re.escape(match[1]) + " ")
            if re.match(r"(?:guest-mode|authentication open|ssid |no shutdown)", line):
                return re.compile(re.escape(line) + "$")
        return FakeCiscoRouting._setting(context, line)


def request(table, key, changes=None, *, op="update", impact=True, request_id="req-0001-example"):
    return parse_request(request_bytes(table=table, key=key, changes=changes or {}, op=op, request_id=request_id,
                                       **({"endpoint_impact": key} if impact else {})))


def ios_fixture(fake, text):
    return fake.snapshot().replace("\nend\n", f"\n!\n{text}\n!\nend\n")


def apply_model(model, platform, firmware, req, *, protected=None):
    text = model.snapshot()
    plan = engine.build_plan(platform, text.encode(), req, firmware=firmware, protected=protected)
    model.apply(plan["commands"])
    assert engine.verify(plan, model.snapshot().encode())["result"] == "match"
    assert engine.verify(plan, prediction.snapshot_after(text, plan).encode())["result"] == "match"
    return plan


def roundtrip(model, platform, firmware, req):
    before = model.config()
    plan = apply_model(model, platform, firmware, req)
    model.apply(plan["inverse"])
    assert model.config() == before
    assert engine.verify(plan, model.snapshot().encode(), "before")["result"] == "match"
    return plan


@pytest.mark.parametrize("node", ["iosv", "iolxe"])
def test_ios_boot_image_and_unset_default(node):
    fake = FakeIos(node)
    config = re.sub(r"(?m)^boot system .*\n", "", fake.snapshot())
    model = ConfigModel(fake.platform, config)
    plan = roundtrip(model, fake.platform, fake.firmware,
                     request("cisco-boot", "system", {"image": "flash:new.bin"}))
    assert plan["predicted"]["before"] == {}
    assert plan["inverse"] == ["configure terminal", "no boot system", "end"]


def test_nxos_boot_and_feature_round_trip():
    fake = FakeNxos()
    config = re.sub(r"(?m)^boot nxos .*", "boot nxos bootflash:/current.bin", fake.snapshot())
    model = ConfigModel("nxos", config)
    roundtrip(model, "nxos", fake.firmware, request("cisco-boot", "system", {"image": "bootflash:/next.bin"}))
    plan = roundtrip(model, "nxos", fake.firmware, request("nxos-feature", "scp-server", {"enabled": "enabled"}))
    assert plan["predicted"] == {"before": {}, "after": {"enabled": "enabled"}}
    assert plan["commands"] == ["configure terminal", "feature scp-server", "end"]
    assert plan["inverse"] == ["configure terminal", "no feature scp-server", "end"]


def test_ios_boot_replacement_preserves_existing_cli_form_and_refuses_a_boot_list():
    fake = FakeIos("iosv")
    first = "boot system flash flash:current.bin"
    text = ios_fixture(fake, first)
    req = request("cisco-boot", "system", {"image": "flash:next.bin"})
    model = ConfigModel("ios", text)
    plan = roundtrip(model, "ios", fake.firmware, req)
    assert plan["inverse"] == ["configure terminal", "no boot system", first, "end"]
    text = ios_fixture(fake, first + "\nboot system flash:recovery.bin")
    with pytest.raises(Rejected, match="duplicate routing attributes|outside the supported"):
        apply_model(ConfigModel("ios", text), "ios", fake.firmware, req)


def test_nxos_does_not_remove_feature_with_configured_dependencies():
    fake = FakeNxos()
    model = ConfigModel("nxos", fake.snapshot() + "\nlldp holdtime 150\n")
    with pytest.raises(Rejected, match="explicit LLDP"):
        apply_model(model, "nxos", fake.firmware, request("nxos-feature", "lldp", {"enabled": "disabled"}))


def test_aironet_ssid_and_tagged_radio():
    fake = FakeIos("iosv")
    text = ios_fixture(fake, """interface Dot11Radio0
 no ip address
!
interface Dot11Radio0.45
 encapsulation dot1Q 45
 bridge-group 45
!
interface GigabitEthernet0.45
 encapsulation dot1Q 45
 bridge-group 45""")
    model = ConfigModel("ios", text)
    create = request("ios-ap-ssid", "Trial", {"open-authentication": "enabled", "vlan": 45}, op="create")
    plan = apply_model(model, "ios", fake.firmware, create)
    binding = request("ios-ap-radio-ssid", "0:Trial", {"attached": "enabled"}, op="create")
    roundtrip(model, "ios", fake.firmware, binding)
    with pytest.raises(Rejected, match="protected VLAN"):
        apply_model(model, "ios", fake.firmware, binding, protected={"vlan": ["45"]})
    unset_vlan = request("ios-ap-ssid", "Trial", {"vlan": None})
    roundtrip(model, "ios", fake.firmware, unset_vlan)
    bound = apply_model(model, "ios", fake.firmware, binding)
    with pytest.raises(Rejected, match="explicit target VLAN"):
        apply_model(model, "ios", fake.firmware, unset_vlan)
    with pytest.raises(Rejected, match="matching dot1q"):
        apply_model(model, "ios", fake.firmware, request("ios-ap-ssid", "Trial", {"vlan": 46}))
    model.apply(bound["inverse"])
    model.apply(plan["inverse"])
    assert model.config() == ConfigModel("ios", text).config()


@pytest.fixture
def controller():
    fake = FakeIos("iolxe")
    text = ios_fixture(fake, """vlan 310
 name Staff
!
wireless profile policy StaffPolicy
 vlan 310
 no shutdown
!
wireless profile policy SparePolicy
 vlan 310
!
wireless tag policy StaffTag
 description Existing
!
wireless tag site Office
!
wireless tag rf StaffRF
!
ap dot11 5ghz rf-profile CustomRF
 channel add 44
 channel add 48
!
wlan Existing 34 Guest
 security wpa akm dot1x
 no shutdown
!
wlan Spare 35 Spare""")
    return fake.firmware, ConfigModel("iosxe", text)


def test_wlc_wlan_create_rename_and_toggle(controller):
    version, model = controller
    plan = roundtrip(model, "iosxe", version, request("wlc-wlan", "New", {"id": 36, "ssid": "Trial"}, op="create"))
    assert plan["predicted"]["after"] == {"id": "36", "ssid": "Trial"}
    roundtrip(model, "iosxe", version, request("wlc-wlan", "Spare", {"ssid": "Renamed"}))
    plan = roundtrip(model, "iosxe", version, request("wlc-wlan", "Existing", {"enabled": "disabled"}))
    assert plan["commands"] == ["configure terminal", "wlan Existing", "shutdown", "end"]
    with pytest.raises(Rejected, match="disabled WLAN"):
        apply_model(model, "iosxe", version, request("wlc-wlan", "Existing", {"ssid": "Renamed"}))
    with pytest.raises(Rejected, match="endpoint_impact"):
        apply_model(model, "iosxe", version,
                    request("wlc-wlan", "Existing", {"enabled": "disabled"}, impact=False))


def test_wlc_unrelated_ssid_with_spaces_does_not_hide_identity_or_id(controller):
    version, base = controller
    text = base.snapshot().replace("wlan Spare 35 Spare", "wlan Spare 35 Guest WiFi")
    model = ConfigModel("iosxe", text)
    roundtrip(model, "iosxe", version, request("wlc-wlan", "Existing", {"enabled": "disabled"}))
    assert ("wlan Spare 35 Guest WiFi",) in model.config()
    with pytest.raises(Rejected, match="name or ID is already in use"):
        apply_model(model, "iosxe", version, request("wlc-wlan", "New", {"id": 35, "ssid": "Trial"}, op="create"))
    with pytest.raises(Rejected, match="outside the supported routing profile"):
        apply_model(model, "iosxe", version, request("wlc-wlan", "Spare", {"enabled": "enabled"}))


def test_wlc_policy_rf_and_ap_bindings(controller):
    version, model = controller
    roundtrip(model, "iosxe", version, request("wlc-policy-profile", "StaffPolicy", {"vlan": "Staff"}))
    roundtrip(model, "iosxe", version, request("wlc-policy-wlan", "StaffTag:Existing",
                                               {"policy": "StaffPolicy"}, op="create"))
    roundtrip(model, "iosxe", version, request("wlc-ap-tags", "aaaa.bbbb.cccc",
                                               {"policy-tag": "StaffTag", "site-tag": "Office", "rf-tag": "StaffRF"},
                                               op="create"))
    roundtrip(model, "iosxe", version, request("wlc-rf-profile", "5ghz:CustomRF",
                                               {"width": "40", "min-power": 4, "max-power": 18}))
    plan = roundtrip(model, "iosxe", version, request("wlc-rf-channel", "5ghz:CustomRF:44", {"state": "excluded"}))
    assert plan["commands"][2] == "channel remove 44"
    assert plan["inverse"][2] == "channel add 44"
    with pytest.raises(Rejected, match="existing explicit policy tag"):
        apply_model(model, "iosxe", version, request("wlc-policy-wlan", "Wrong:Existing",
                                                      {"policy": "StaffPolicy"}, op="create"))


def test_wlc_can_modify_and_restore_an_omitted_default_channel():
    class RadioModel(ConfigModel):
        def query_status(self, command):
            assert command == "show ap rf-profile name Example detail"
            index = self.config()
            allowed = "1,11" if (header, "channel remove 6") in index else "1,6,11"
            return 0, f"RF Profile Name : Example\nBand : 2.4 GHz\nDCA Channel List : {allowed}\n"

        def _write(self, context, line):
            if line == "channel add 6":
                del self.lines[self._index()[(*context, "channel remove 6")]]
            else:
                super()._write(context, line)

    fake = FakeIos("iolxe")
    header = "ap dot11 24ghz rf-profile Example"
    text = ios_fixture(fake, header)
    model = RadioModel("iosxe", text)
    device = SimpleNamespace(platform="iosxe", firmware=fake.firmware)
    key = "24ghz:Example:6"
    access = iosxe_wlc_profiles.channel_access(model, device, "wlc-rf-channel", key)
    plan = apply_model(access, "iosxe", fake.firmware, request("wlc-rf-channel", key, {"state": "excluded"}))
    assert plan["predicted"] == {"before": {"state": "allowed"}, "after": {"state": "excluded"}}
    assert "channel remove 6" in model.snapshot()
    access.apply(plan["inverse"])
    assert model.snapshot() == text
    assert engine.verify(plan, access.snapshot().encode(), expect="before")["result"] == "match"
    model.query_status = lambda _command: (0, "RF Profile Name : Other\nBand : 2.4 GHz\nDCA Channel List : 1,6,11")
    with pytest.raises(Rejected, match="complete allowed channel list"):
        access.snapshot()


class CheckpointDevice(FakeIos):
    def __init__(self, node="iosv"):
        super().__init__(node)
        self.checkpoints = {}
        self.checkpoint_commands = []

    def query_status(self, command):
        if command == "dir flash:":
            files = "\n".join(f" 1 -rw- 240 Jan 01 2026 {path.split(':')[1]}" for path in self.checkpoints)
            return 0, f"Directory of flash:/\n{files}\n100000 bytes total (90000 bytes free)\n"
        if command.startswith("more "):
            return 0, "\n".join(self.checkpoints[command.split()[1]]) + "\n"
        return 0, self.query(command)

    def apply(self, steps, spec):
        first = steps[0]
        if isinstance(first, tuple):
            assert steps[1:] == [""]
            first = first[1]
        if re.fullmatch(r"copy running-config \S+|configure replace \S+ force|delete /force \S+", first):
            self.checkpoint_commands.append(first)
            verb, arg, path, *_ = first.split()
            if verb == "copy":
                assert path not in self.checkpoints
                self.checkpoints[path] = list(self.lines)
            elif verb == "delete":
                del self.checkpoints[path]
            else:
                self.lines = list(self.checkpoints[path])
            return len(steps)
        return super().apply(steps, spec)


def test_checkpoint_uses_approved_plan_and_verifies_return(tmp_path):
    device = CheckpointDevice()
    runtime = make_runtime(tmp_path, device)
    name = "lab-ios"
    runtime.config.devices[name] = replace(runtime.config.devices[name], opt_in=("cisco-checkpoint",))
    certify(runtime, device, name)
    original = device.snapshot()

    def operation(verb, key="Trial"):
        fields = {"operation": verb, "filesystem": "flash:"}
        if verb == "restore":
            fields.update({"console": "verified", "rollback-checkpoint": "Recovery"})
        selected = request("cisco-checkpoint", key, fields, op="checkpoint", request_id=f"checkpoint-{verb}-{key}")
        planned = execute.preview(runtime, name, selected)
        assert planned["result"] == "ready", planned
        with pytest.raises(Rejected, match="approved preview"):
            execute.apply(runtime, name, selected)
        record = execute.apply(runtime, name, selected, expected_plan_sha256=planned["plan_sha256"])
        assert record["result"] == "confirmed", record.get("reason")
        assert engine._read_plan(record["plan"]) == record["plan"]
        restarted = execute.Runtime(runtime.config, lambda _device: device, sleep=device.advance, require_export=False)
        assert execute.apply(restarted, name, selected, expected_plan_sha256=planned["plan_sha256"]) == record
        return record

    operation("create")
    device.lines.insert(-1, "alias exec Trial show clock")
    pre_restore = device.snapshot()
    operation("create", "Recovery")
    restore = operation("restore")
    assert device.snapshot() == original
    # the restore changes running-config only and its record says so
    assert device.saves == 0 and "running_configuration_only" in [step["step"] for step in restore["steps"]]
    assert restore["plan"]["predicted"]["before"]["rollback_checkpoint"] == "Recovery"
    assert restore["plan"]["inverse"] == ["configure replace flash:netops-checkpoint-Recovery.cfg force"]
    device.apply(restore["plan"]["inverse"], None)
    assert device.snapshot() == pre_restore
    device.apply(restore["plan"]["commands"], None)
    operation("delete")
    operation("delete", "Recovery")
    assert device.checkpoints == {}
    assert len(device.checkpoint_commands) == 7


REFUSED_DETAIL = "SSHConnectionRefused: The device refused the SSH connection during setup."


class CheckpointNxos(FakeNxos):
    def query_status(self, command):
        return 0, self.query(command)


@pytest.mark.parametrize("failure,detail", [
    (SSHConnectionRefused(), REFUSED_DETAIL),
    (AccessError("query failed: password: Qz9SecretValue"), "AccessError: query failed: password: [REDACTED]"),
    # None of these texts was written for the journal.
    (api.AccessError("private core text"), "AccessError"),
    (TransportSSHConnectionRefused(), "SSHConnectionRefused"),
    (OSError("private system text"), "OSError"),
    (RuntimeError("private program text"), "RuntimeError"),
], ids=["refused", "admin", "core", "core-refused", "system", "program"])
@pytest.mark.parametrize("platform,node", [("ios", "iosv"), ("iosxe", "iolxe"), ("nxos", None)])
def test_failed_readback_detail_names_only_admin_access_errors(tmp_path, monkeypatch, platform, node, failure, detail):
    device = CheckpointNxos() if platform == "nxos" else CheckpointDevice(node)
    runtime = (make_nxos_runtime if platform == "nxos" else make_runtime)(tmp_path, device)
    name, = (name for name, item in runtime.config.devices.items() if item.platform == platform)
    runtime.config.devices[name] = replace(runtime.config.devices[name], opt_in=("cisco-checkpoint",))
    certify(runtime, device, name)
    selected = request("cisco-checkpoint", "Trial", {"operation": "create"} | (
        {} if platform == "nxos" else {"filesystem": "flash:"}), op="checkpoint")
    preview = execute.preview(runtime, name, selected)
    assert preview["result"] == "ready", preview
    snapshot = device.snapshot

    def unavailable():
        if device.checkpoints:
            raise failure
        return snapshot()

    monkeypatch.setattr(device, "snapshot", unavailable)
    record = execute.apply(runtime, name, selected, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "unknown", record
    stored = runtime.store.operation(record["change_id"])
    listed = execute.status_record(runtime, stored)
    for shown in (record, stored, listed):
        assert [step["detail"] for step in shown["steps"] if step["step"] == "postcheck_failed"] == [detail]
    audited = [json.loads(line) for line in Path(runtime.config.audit_file).read_text().splitlines()]
    assert [event["detail"] for event in audited if event.get("step") == "postcheck_failed"] == [detail]


def test_restore_refuses_unverified_recovery_before_dispatch(tmp_path):
    device = CheckpointDevice()
    runtime = make_runtime(tmp_path, device)
    name = "lab-ios"
    runtime.config.devices[name] = replace(runtime.config.devices[name], opt_in=("cisco-checkpoint",))
    certify(runtime, device, name)
    original = list(device.lines)
    device.checkpoints["flash:netops-checkpoint-Trial.cfg"] = original
    device.lines.insert(-1, "alias exec Trial show clock")
    pre_restore = device.snapshot()
    fields = {"operation": "restore", "filesystem": "flash:", "console": "verified"}

    for extra in ({}, {"rollback-checkpoint": "trial"}):
        req = request("cisco-checkpoint", "Trial", fields | extra, op="checkpoint")
        with pytest.raises(Rejected, match="separate named rollback-checkpoint"):
            execute.preview(runtime, name, req)
    req = request("cisco-checkpoint", "Trial", fields | {"rollback-checkpoint": "Reference"}, op="checkpoint")
    assert "must match the running configuration" in execute.preview(runtime, name, req)["reasons"][0]
    device.checkpoints["flash:netops-checkpoint-Reference.cfg"] = original
    assert "must match the running configuration" in execute.preview(runtime, name, req)["reasons"][0]
    device.checkpoints["flash:netops-checkpoint-Reference.cfg"] = list(device.lines)
    approved = execute.preview(runtime, name, req)
    assert approved["result"] == "ready", approved

    # Disappear after apply has reproduced the approved plan, during its final recheck.
    query = device.query_status
    recovery_reads = 0

    def lose_recovery(command):
        nonlocal recovery_reads
        if command == "more flash:netops-checkpoint-Reference.cfg":
            recovery_reads += 1
            if recovery_reads > 1:
                return 1, "file not found"
        return query(command)

    device.query_status = lose_recovery
    record = execute.apply(runtime, name, req, expected_plan_sha256=approved["plan_sha256"])
    assert record["result"] == "rejected"
    assert device.checkpoint_commands == []
    assert device.snapshot() == pre_restore


def test_unknown_restore_retains_the_verified_console_recovery(tmp_path):
    device = CheckpointDevice()
    runtime = make_runtime(tmp_path, device)
    name = "lab-ios"
    runtime.config.devices[name] = replace(runtime.config.devices[name], opt_in=("cisco-checkpoint",))
    certify(runtime, device, name)
    device.checkpoints["flash:netops-checkpoint-Trial.cfg"] = list(device.lines)
    device.lines.insert(-1, "alias exec Example show clock")
    device.checkpoints["flash:netops-checkpoint-Recovery.cfg"] = list(device.lines)
    pre_restore = device.snapshot()
    req = request("cisco-checkpoint", "Trial", {"operation": "restore", "filesystem": "flash:", "console": "verified",
                                                "rollback-checkpoint": "Recovery"}, op="checkpoint")
    approved = execute.preview(runtime, name, req)
    assert approved["result"] == "ready", approved
    apply = device.apply

    def interrupted(steps, spec):
        if steps == ["configure replace flash:netops-checkpoint-Trial.cfg force"]:
            device.lines.insert(-1, "alias exec Partial show clock")
            raise AccessError("interrupted restore")
        return apply(steps, spec)

    device.apply = interrupted
    record = execute.apply(runtime, name, req, expected_plan_sha256=approved["plan_sha256"])
    assert record["result"] == "unknown"
    assert device.snapshot() != pre_restore
    recovery = engine._read_plan(record["plan"])["inverse"]
    assert recovery[0] in approved["rollback_evidence"]
    apply(recovery, None)
    assert device.snapshot() == pre_restore


def test_nxos_checkpoint_patch_uses_native_progress_and_empty_marker():
    directory = Path(__file__).parent / "fixtures" / "nxos_9_3_12"
    empty = (directory / "show-diff-rollback-patch-running-checkpoint__empty.txt").read_text()
    changed = (directory / "show-diff-rollback-patch-running-checkpoint__with-scheduler.txt").read_text()
    device = CheckpointDevice()
    device.query_status = lambda _command: (0, empty)
    assert cisco_restore._nx_diff(device, "Trial")[1]
    device.query_status = lambda _command: (0, changed)
    assert not cisco_restore._nx_diff(device, "Trial")[1]
    device.query_status = lambda _command: (0, "Collecting Running-Config\n")
    with pytest.raises(Rejected, match="incomplete"):
        cisco_restore._nx_diff(device, "Trial")


@pytest.mark.parametrize(("node", "boot"), [
    ("iosv", "BOOT path-list : flash:/current.bin,12;\n"),
    ("iolxe", "Current Boot Variables:\nBOOT variable = flash:previous.bin;\n"
              "Boot Variables on next reload:\nBOOT variable = flash:current.bin;\n"),
])
def test_upgrade_preview_does_not_dispatch_reload(tmp_path, node, boot):
    image = "flash:next.bin"
    checksum = "a" * 128
    device = CheckpointDevice(node)
    runtime = make_runtime(tmp_path, device)
    name = "lab-ios"

    def query(command):
        answers = {"dir flash:": " 1 -rw- 400 Jan 01 2026 next.bin\n",
                   "show boot": boot,
                   "verify /sha512 " + image: checksum,
                   "show license summary": "License status: authorized\n"}
        return (0, answers[command]) if command in answers else (0, device.query(command))

    device.query_status = query
    req = request("cisco-upgrade", image, {"checksum": checksum, "console": "verified"}, op="upgrade")
    with pytest.raises(Rejected, match="opt_in"):
        execute.apply(runtime, name, req)
    runtime.config.devices[name] = replace(runtime.config.devices[name], opt_in=("cisco-upgrade",))
    certify(runtime, device, name)
    device.lines.insert(-1, "boot system flash:current.bin")
    planned = execute.preview(runtime, name, req)
    assert planned["result"] == "preflight-only", planned
    assert planned["commands"] == ["configure terminal", "no boot system", "boot system flash:next.bin", "end",
                                   "show running-config | include ^boot system", "write memory", "reload"]
    model = ConfigModel("ios", device.snapshot())
    model.apply(planned["commands"][:4])
    assert [line for line in model.lines if line.startswith("boot system ")] == ["boot system flash:next.bin"]
    with pytest.raises(Rejected, match="preview only"):
        execute.apply(runtime, name, req, expected_plan_sha256=planned["plan_sha256"])
    assert device.checkpoint_commands == []
    assert device.applied_blocks == []
    device.lines.insert(-1, "boot system flash:fallback.bin")
    assert execute.preview(runtime, name, req)["reason_codes"] == ["cisco_boot_scope"]


@pytest.fixture
def nxos_upgrade():
    image = "bootflash:nxos-next.bin"
    checksum = "a" * 64
    table = ("Compatibility check is done:\nModule  bootable  Impact  Install-type  Reason\n"
             "------  --------  ------  ------------  ------\n1 yes non-disruptive reset\n2 yes disruptive reset\n")
    impact_command = "show install all impact nxos " + image
    footer = "\nImages will be upgraded according to following table:\n1 nxos old next yes\n"
    reads = {"dir bootflash:": "  802400 Dec 02 04:45:12 2026 nxos-next.bin\n  4096 Dec 02 04:45:12 2026 other.bin/",
             "show version": "Cisco Nexus Operating System (NX-OS) Software",
             "show boot": "NXOS variable = bootflash:/current.bin",
             "show file " + image + " sha256sum": checksum,
             "show install all status": "No installation has taken place since the last reboot.\n",
             impact_command: table + footer}
    req = request("cisco-upgrade", image, {"checksum": checksum, "console": "verified", "impact-check": "run"},
                  op="upgrade")
    return req, reads, impact_command, table, footer


def test_default_nxos_upgrade_preview_skips_installer(tmp_path, nxos_upgrade):
    opt_in, reads, impact_command, _, _ = nxos_upgrade
    req = request(opt_in.table, opt_in.key, {"checksum": opt_in.changes["checksum"], "console": "verified"},
                  op=opt_in.op)
    device = FakeNxos()
    runtime = make_nxos_runtime(tmp_path, device)
    name = "lab-nxos"
    runtime.config.devices[name] = replace(runtime.config.devices[name], opt_in=(req.table,))
    certify(runtime, device, name)
    reads_seen = []
    original_query = device.query_status

    def query(command):
        reads_seen.append(command)
        return (0, reads[command]) if command in reads else original_query(command)

    device.query_status = query
    planned = execute.preview(runtime, name, req)
    assert planned["result"] == "preflight-only", planned
    assert planned["commands"] == ["install all nxos " + req.key]
    assert "impact" not in planned["predicted"]["before"]
    assert impact_command not in reads_seen
    assert "show install all status" not in reads_seen
    assert {"dir bootflash:", "show version", "show boot", f"show file {req.key} sha256sum"} <= set(reads_seen)


@pytest.mark.parametrize(("status", "reason"), [
    ("There is an on-going installation...\nEnter Ctrl-C to go back to the prompt.\n", "cisco_installer_busy"),
    ("No install status available.\n", "cisco_read_unreadable"),
])
def test_nxos_impact_requires_idle_installer(nxos_upgrade, status, reason):
    req, reads, _, _, _ = nxos_upgrade
    reads["show install all status"] = status
    commands = []

    def query(command):
        commands.append(command)
        return 0, reads[command]

    with pytest.raises(Rejected) as refused:
        cisco_maintenance.upgrade_plan(SimpleNamespace(query_status=query), SimpleNamespace(platform="nxos"),
                                       req, FakeNxos().snapshot(), "9.3(12)")
    assert refused.value.reason_codes == [reason]
    assert "show install all status" in refused.value.reasons[0]
    assert [command for command in commands if command.startswith("show install all")] == ["show install all status"]


def test_nxos_upgrade_plan_checks_every_reported_module(nxos_upgrade):
    req, reads, impact_command, table, footer = nxos_upgrade
    access = SimpleNamespace(query_status=lambda command: (0, reads[command]))
    device = SimpleNamespace(platform="nxos")
    config = FakeNxos().snapshot()
    before, _, checks, commands = cisco_maintenance.upgrade_plan(access, device, req, config, "9.3(12)")
    assert before["impact"] == "disruptive"
    assert checks[-1].endswith("2 module(s).")
    assert commands == ["install all nxos " + req.key]
    for row in ("3 no - -", "3 yes - reset", "3 unreadable", "2 yes disruptive reset",
                "3 no disruptive reset Incompatible image"):
        reads[impact_command] = table + row + "\n" + footer
        with pytest.raises(Rejected, match="compatible, bootable"):
            cisco_maintenance.upgrade_plan(access, device, req, config, "9.3(12)")
    reads[impact_command] = table.split("2 yes disruptive reset", 1)[0]
    with pytest.raises(Rejected) as incomplete:
        cisco_maintenance.upgrade_plan(access, device, req, config, "9.3(12)")
    assert incomplete.value.reason_codes == ["cisco_read_unreadable"]
    reads["dir bootflash:"] = "4096 Dec 02 04:45:12 2026 nxos-next.bin/"
    with pytest.raises(Rejected, match="regular local file"):
        cisco_maintenance.upgrade_plan(access, device, req, config, "9.3(12)")


@pytest.mark.parametrize(("failure", "readback", "reason", "message"), [
    ("nonzero", None, "cisco_read_unreadable", "incomplete or refused output"),
    ("empty", None, "cisco_read_unreadable", "incomplete or refused output"),
    ("timeout", "There is an on-going installation...", "cisco_installer_busy", "still reports an active"),
    ("timeout", "No install operation in progress.", "cisco_installer_busy", "now idle"),
    ("timeout", "", "cisco_installer_busy", "could not be verified"),
])
def test_nxos_upgrade_plan_rejects_failed_impact_ssh_read(monkeypatch, nxos_upgrade, failure, readback, reason, message):
    req, reads, impact_command, _, _ = nxos_upgrade
    device = SimpleNamespace(name="fixture", platform="nxos", address="192.0.2.55", port=22, legacy_ssh=None)
    access = DeviceAccess.__new__(DeviceAccess)
    access.device = device
    access.credential = object()
    access._host_key = lambda _address: "pin"
    calls = []
    status_command = "show install all status"

    def run_command(_address, _port, _login, _credential, _pin, command, *, legacy_ssh, timeout_seconds, **_options):
        calls.append((command, timeout_seconds))
        if command == impact_command and failure == "timeout":
            raise ssh.SshError(f"ssh did not finish within {timeout_seconds} seconds")
        rc = int(command == impact_command and failure == "nonzero")
        if command == status_command and len(calls) >= 2 and calls[-2][0] == impact_command:
            output = readback
        else:
            output = "\n " if command == impact_command and failure == "empty" else reads[command]
        return SimpleNamespace(rc=rc, stdout=output.encode())

    monkeypatch.setattr(ssh, "run_command", run_command)
    with pytest.raises(Rejected) as failed:
        cisco_maintenance.upgrade_plan(access, device, req, FakeNxos().snapshot(), "9.3(12)")
    assert failed.value.reason_codes == [reason]
    assert message in failed.value.reasons[0]
    assert [command for command, _ in calls if command.startswith("show install all")] == (
        [status_command, impact_command, status_command] if failure == "timeout" else [status_command, impact_command])
    assert dict(calls)[impact_command] == 300
    assert {seconds for command, seconds in calls if command != impact_command} == {60.0}


def test_boot_profile_refuses_ios_directory_named_bin(tmp_path):
    device = CheckpointDevice()
    runtime = make_runtime(tmp_path, device)
    name = "lab-ios"
    runtime.config.devices[name] = replace(runtime.config.devices[name], opt_in=("cisco-boot",))
    certify(runtime, device, name)
    query = device.query_status
    entry = " 1 drw- 0 Jan 01 2026 next.bin\n"
    device.query_status = lambda command: (0, entry) if command == "dir flash:" else query(command)
    req = request("cisco-boot", "system", {"image": "flash:next.bin"})
    rejected = execute.preview(runtime, name, req)
    assert rejected["reason_codes"] == ["cisco_image_missing"], rejected["reasons"]
    entry = entry.replace("drw-", "-rw-")
    entry = entry.replace("next.bin", "other next.bin")
    assert execute.preview(runtime, name, req)["reason_codes"] == ["cisco_image_missing"]
    entry = entry.replace("2026 other ", "2026 04:45:12 +00:00 ")
    assert execute.preview(runtime, name, req)["result"] == "ready"
    assert device.applied_blocks == []


def test_registrations_and_safe_targets():
    registered = profiles.load_profiles()
    assert ("iosxe", "wlc-wlan") in registered and ("ios", "wlc-wlan") not in registered
    assert ("nxos", "nxos-feature") in registered and ("iosxe", "nxos-feature") not in registered
    with pytest.raises(Rejected):
        cisco_restore.target("nxos", request("cisco-checkpoint", "netops-sg-test", {"operation": "delete"}, op="checkpoint"))
    with pytest.raises(Rejected):
        cisco_maintenance.upgrade_request("nxos", request("cisco-upgrade", "tftp://host/file.bin", {}, op="upgrade"))
