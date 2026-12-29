"""Read immutable 1.0.22 archives. Never regenerate the inputs in these tests."""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import plugin_host
from netops.files import write_private
from netops_admin import backup
from netops_core.plugins.ft.adapter import fortios_restore
from netops_admin.errors import Rejected

backup_ios = plugin_host.cisco_layer("adapter.backup_ios")
backup_nxos = plugin_host.cisco_layer("adapter.backup_nxos")
backup_xe = plugin_host.cisco_layer("adapter.backup_xe")

backup_eos = plugin_host.family_layer("eos", "adapter.backup_eos")
backup_junos = plugin_host.family_layer("junos", "adapter.backup_junos")
eos_maintenance = plugin_host.family_layer("eos", "adapter.eos_maintenance")

backup_exos = plugin_host.xt_layer("adapter.backup_exos")

backup_fabric_engine = plugin_host.xt_layer("adapter.backup_fabric_engine")
fabric_engine_restore = plugin_host.xt_layer("adapter.fabric_engine_restore")

GOLDEN = Path(__file__).parent / "fixtures" / "backup-1.0.22"
TEST_KEY = bytes(range(32))
ENDPOINT = "192.0.2.10:22"
TARGET = sha256(ENDPOINT.encode()).hexdigest()[:32]
SERIAL = "FGTEXAMPLE0000001"
FORTIOS = b"""#config-version=FGT60F-7.6.8-FW-build3744-250101:opmode=0:vdom=0:user=example
config system global
    set hostname example
end
config system interface
    edit "port1"
        set ip 192.0.2.10 255.255.255.0
    next
end
config system admin
    edit "example"
        set accprofile "super_admin"
    next
end
config firewall address
    edit "example"
        set subnet 192.0.2.0 255.255.255.0
    next
end
"""
EXOS = b"""<?xml version="1.0"?>
<xos-configuration platform="EXOS-VM" version="33.6.1.14" checksum="1234abcd">
  <xos-module-aaa/>
  <xos-module-cfgmgr/>
  <xos-module-devmgr/>
  <xos-module-vlan>
    <vlan name="example" ipaddress="192.0.2.10"/>
  </xos-module-vlan>
</xos-configuration>
"""
JUNOS = b"""## Last commit: 2026-01-01 00:00:00 UTC by example
version 26.2R1.7;
system {
    host-name example;
    name-server {
        192.0.2.53;
    }
}
"""
RUNNING = b"config terminal\nssh\nntp server 192.0.2.10\nend\n"
STARTUP = RUNNING.replace(b"192.0.2.10", b"192.0.2.11")
IOS = b"!\nversion 15.9\nhostname example\nntp server 192.0.2.10\nend\n"
XE = IOS.replace(b"15.9", b"17.18")
NXOS = (b"!Command: show running-config\nversion 9.3(12)\nhostname example\n"
        b"interface mgmt0\n  ip address 192.0.2.10/24\n")
EOS = (b"! device: example (cEOSLab, EOS-4.36.1F)\nhostname example\n"
       b"interface Management0\n   ip address 192.0.2.10/24\nend\n")

# The original Junos filename carries both the endpoint digest and the rescue marker.
ARCHIVES = {
    "fortios": FORTIOS, "exos": EXOS, "eos": EOS, "ios": IOS, "xe": XE, "nxos": NXOS,
    "junos": JUNOS, "junos-rescue": JUNOS.replace(b"Last commit:", b"Last changed:"),
    "fabric-engine": (RUNNING, STARTUP),
}


def restore(source, platform, output):
    """Check the device restore input and the private file an operator can extract."""
    if platform == "fortios":
        identity = dict(model="FortiGate-60F", version="7.6.8", build=3744,
                        serial_sha256=sha256(SERIAL.encode()).hexdigest())
        with plugin_host.converting():
            data, info = fortios_restore._archive(
                plugin_host.operation_host("fortios-restore", "fortios"), source, backup._key(), identity, None)
        assert info["format"] == 2 and info["serial_source"] == "archive"
        assert data == FORTIOS
    elif platform == "fabric-engine":
        pair = fabric_engine_restore._saved_startup(source, backup_fabric_engine.load)
        assert pair.endpoint == ENDPOINT and pair.startup_path == "/intflash/config.cfg"
        assert (pair.running.data, pair.startup.data) == ARCHIVES[platform]
    elif platform == "exos":
        assert backup_exos.sealed_configuration(source) == EXOS
    elif platform == "eos":
        device = SimpleNamespace(address="192.0.2.10", port=22)
        request = SimpleNamespace(op="update", key="config-restore", endpoint_impact="config-restore",
                                  changes={"archive": str(source), "console-confirmed": "yes"})
        _, data, text = eos_maintenance._read_restore(device, request)
        assert data == EOS and text == EOS.decode()
    elif platform.startswith("junos"):
        assert source.name.startswith(backup_junos._target_prefix("192.0.2.10", 22) + "-")

    # Junos unseal and restore share _sealed_text, including the rescue header check.
    extract = {
        "fortios": backup.unseal, "exos": backup_exos.unseal, "eos": backup_eos.unseal,
        "fabric-engine": fabric_engine_restore.prepare_startup,
        "ios": backup_ios.unseal, "xe": backup_xe.unseal, "nxos": backup_nxos.unseal,
        "junos": backup_junos.unseal, "junos-rescue": backup_junos.unseal,
    }
    assert extract[platform](source, output)["result"] == "confirmed"
    assert output.stat().st_mode & 0o777 == 0o600
    assert output.read_bytes() == (STARTUP if platform == "fabric-engine" else ARCHIVES[platform])


@pytest.mark.parametrize("platform", ARCHIVES)
@pytest.mark.parametrize("damage", [None, "version", "tag"], ids=["original", "unknown-version", "bad-tag"])
def test_restore_1022(tmp_path, monkeypatch, platform, damage):
    monkeypatch.setenv("NETOPS_BACKUP_KEY", TEST_KEY.hex())
    fixture = GOLDEN / (platform + ".netops-backup")
    if platform.startswith("junos"):
        marker = "-rescue" if platform == "junos-rescue" else ""
        fixture, = GOLDEN.glob(f"junos-{TARGET}{marker}-????????T??????Z-*.netops-backup")
    data = bytearray(fixture.read_bytes())
    if damage == "version":
        data[data.index(0) + 1] = 0xff
    elif damage == "tag":
        data[-1] ^= 1
    source = tmp_path / fixture.name
    write_private(source, bytes(data))
    output = tmp_path / "staging" / ("restore.conf" if platform.startswith("junos") else "restore.cfg")
    output.parent.mkdir(mode=0o700)
    if damage is None:
        restore(source, platform, output)
    else:
        with pytest.raises(Rejected) as refused:
            restore(source, platform, output)
        assert refused.value.reason_codes == ["backup_invalid"]
        assert not output.exists()


@pytest.mark.parametrize("damage", ["wrong-key", "truncated", "foreign"])
def test_archive_regression_refuses_invalid_input(tmp_path, damage):
    source = tmp_path / "archive"
    sealed = backup._seal(FORTIOS, TEST_KEY, backup.MAGIC)
    assert backup._open(sealed, TEST_KEY, backup.MAGIC) == (FORTIOS, None)
    if damage == "truncated":
        sealed = sealed[:-1]
    elif damage == "foreign":
        sealed = backup._seal(EXOS, TEST_KEY, backup_exos.MAGIC)
    write_private(source, sealed)
    with pytest.raises(Rejected) as refused:
        backup.read_archive(source, TEST_KEY[::-1] if damage == "wrong-key" else TEST_KEY)
    assert refused.value.reason_codes == ["backup_invalid"]


def test_seal_new_regression_authenticates_and_never_overwrites(tmp_path):
    binding = dict(serial=SERIAL, model="FGT60F", version="7.6.8", build=3744)
    source = tmp_path / "archive"
    digest = backup.seal_new(tmp_path, source.name, FORTIOS, TEST_KEY, binding)
    assert digest == sha256(source.read_bytes()).hexdigest()
    assert backup.read_archive(source, TEST_KEY) == (FORTIOS, binding)
    with pytest.raises(Rejected) as refused:
        backup.seal_new(tmp_path, source.name, b"other", TEST_KEY, binding)
    assert refused.value.reason_codes == ["backup_storage_failed"]
    assert sha256(source.read_bytes()).hexdigest() == digest
