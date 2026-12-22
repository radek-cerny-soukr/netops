from __future__ import annotations

import json
from base64 import b64encode

import pytest

from netops_admin.config import load_config
from netops_admin.errors import Rejected
from netops_core import hostkey


def write(tmp_path, **device):
    body = {"platform": "fortios", "address": "192.0.2.1", "host_key_fingerprint": "SHA256:" + "A" * 43,
            "vault": "/etc/netops-admin/vault.json", "credential": "rw", "check_credential": "ro"}
    body.update(device)
    if body["platform"] == "junos":
        body.setdefault("accounts", ["writer", "reader"])
        body.setdefault("safeguard_seconds", 600)
        body.setdefault("confirm_margin_seconds", 240)
    body = {name: value for name, value in body.items() if value is not None}
    path = tmp_path / "admin.json"
    path.write_text(json.dumps({"version": 1, "state_dir": "/var/lib/a", "audit_file": "/var/lib/a/audit.jsonl",
                                "devices": {"fw-lab": body}}))
    return path


def test_a_device_with_a_separate_check_account_loads(tmp_path):
    assert load_config(write(tmp_path)).devices["fw-lab"].check_credential == "ro"


@pytest.mark.parametrize(("change", "fragment"), [
    ({"check_credential": None}, "needs check_credential"),
    ({"check_credential": "rw"}, "another account"),
    ({"check_address": "192.0.2.1"}, "another address"),
])
def test_the_check_account_is_required_and_separate(tmp_path, change, fragment):
    with pytest.raises(Rejected) as caught:
        load_config(write(tmp_path, **change))
    assert fragment in caught.value.reasons[0]


@pytest.mark.parametrize("value, expected", [(None, 900), (60, 60), (3600, 3600)])
def test_junos_reboot_return_window_loads(tmp_path, value, expected):
    path = write(tmp_path, platform="junos", junos_reboot_return_seconds=value)
    assert load_config(path).devices["fw-lab"].junos_reboot_return_seconds == expected


@pytest.mark.parametrize("platform, value", [("junos", 59), ("junos", 3601), ("junos", True), ("fortios", 900)])
def test_invalid_reboot_return_window_refused(tmp_path, platform, value):
    path = write(tmp_path, platform=platform, junos_reboot_return_seconds=value)
    with pytest.raises(Rejected, match="junos_reboot_return_seconds"):
        load_config(path)


@pytest.mark.parametrize(("platform", "firmware"), [("ios", "15.9(3)M12"), ("iosxe", "17.18.2")])
def test_cisco_ipsec_tunnel_can_be_enabled_with_protected_interfaces(tmp_path, platform, firmware):
    settings = dict(platform=platform, firmware=firmware, accounts=["write", "check"], opt_in=["ipsec-tunnel"])
    path = write(tmp_path, protected={"interface": ["GigabitEthernet0/0"]}, **settings)
    device = load_config(path).devices["fw-lab"]
    assert device.opt_in == ("ipsec-tunnel",)
    assert device.protected["interface"] == ["GigabitEthernet0/0"]

    path = write(tmp_path, protected={"system interface": ["GigabitEthernet0/0"]}, **settings)
    with pytest.raises(Rejected, match="ipsec-tunnel changes need protected interface"):
        load_config(path)


@pytest.mark.parametrize("platform, label", [("fabric_engine", "Fabric Engine"), ("ruckus_zoneflex", "ZoneFlex")])
def test_enrolled_host_key_required(tmp_path, platform, label):
    with pytest.raises(Rejected) as caught:
        load_config(write(tmp_path, platform=platform))
    assert caught.value.diagnostic == ("config.devices[].host_key", "required")
    assert caught.value.reasons == [f"configuration: device fw-lab: {label} requires the enrolled SSH host public key"]


def test_fabric_engine_isolation_rejected_on_fortios(tmp_path):
    with pytest.raises(Rejected) as caught:
        load_config(write(tmp_path, fabric_engine_isolated={"vlan": ["42"]}))
    assert caught.value.diagnostic == ("config.devices[].fabric_engine_isolated", "protected")


def test_only_fabric_engine_requires_whole_minutes(tmp_path):
    key = b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + b"a" * 32).decode()
    settings = dict(platform="fabric_engine", firmware="9.3.1.0", host_key="ssh-ed25519 " + key,
                    host_key_fingerprint=hostkey.fingerprint_of(key), confirm_margin_seconds=20)
    assert load_config(write(tmp_path, **settings, safeguard_seconds=120)).devices["fw-lab"].safeguard_seconds == 120
    with pytest.raises(Rejected, match="whole number of minutes") as caught:
        load_config(write(tmp_path, **settings, safeguard_seconds=121))
    assert caught.value.diagnostic == ("config.devices[].safeguard_seconds", "integer")
    assert load_config(write(tmp_path, safeguard_seconds=121)).devices["fw-lab"].safeguard_seconds == 121
