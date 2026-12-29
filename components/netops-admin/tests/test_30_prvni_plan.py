"""First Cisco plans from captured snapshots. Commands and plan digests measured on the previous release."""

import json
import subprocess
import sys

import pytest
from conftest import FIXTURES, request_bytes


NXOS = "nxos_9_3_12/show-running-config__baseline.txt"
ROUTER = "admin-show-running-config__baseline.txt"


def plan(tmp_path, platform, firmware, snapshot, **request):
    # Start at the application boundary every time. No imports or host setup in the child before the CLI.
    path = tmp_path / "request.json"
    path.write_bytes(request_bytes(reason="Change the network", user_request="Plan the requested change", **request))
    done = subprocess.run(
        [sys.executable, "-B", "-m", "netops_admin", "plan", "--platform", platform,
         "--firmware", firmware, "--snapshot", FIXTURES / snapshot, "--request", path],
        capture_output=True, text=True, timeout=90,
    )
    assert done.returncode == 0, done.stderr or done.stdout
    return json.loads(done.stdout)


@pytest.mark.parametrize("platform,firmware,snapshot,port,digest", [
    ("ios", "15.2(20200924:215240)", "ios_ios_switchports/baseline.conf", "GigabitEthernet1/0",
     "0827b759886b911fa25e9e95982c12b6486e3901150b9df09f4e5a3fc7f1d618"),
    ("iosxe", "17.18.2", "ios_xe_switchports/baseline.conf", "Ethernet0/1",
     "2735d0299ce4aac9d487916513d6ff48e9651d52f75c7c0caf5be41baac69399"),
    ("nxos", "9.3(12)", NXOS, "Ethernet1/48",
     "1ca7bdbb5a5cfee8869502e808b96b404e461b3ae4d5f96534f505532de06587"),
], ids=["ios", "iosxe", "nxos"])
def test_first_vlan_plan(tmp_path, platform, firmware, snapshot, port, digest):
    # A trunk exercises both shared VLAN conversions, including on NX-OS.
    if platform == "nxos":
        changes = {"mode": "trunk", "allowed-vlans": "20,1,10"}
        commands = ["switchport trunk allowed vlan 1,10,20", "switchport mode trunk"]
        inverse = ["switchport mode access", "no switchport trunk allowed vlan"]
    else:
        changes = {"mode": "trunk", "trunk-encapsulation": "dot1q", "allowed-vlans": "3781,3780"}
        commands = ["switchport trunk encapsulation dot1q", "switchport trunk allowed vlan 3780-3781",
                    "switchport mode trunk"]
        inverse = ["switchport mode access", "switchport trunk allowed vlan all", "no switchport trunk encapsulation"]
    document = plan(tmp_path, platform, firmware, snapshot, table="vlan-membership", op="update",
                    key=port, endpoint_impact=port, changes=changes)
    assert document["commands"] == ["configure terminal", "interface " + port, *commands, "end"]
    assert document["inverse"] == ["configure terminal", "interface " + port, *inverse, "end"]
    assert document["plan_sha256"] == digest


@pytest.mark.parametrize("platform,firmware,snapshot,prefix,hop,command,digest", [
    ("ios", "15.9(3)M12", "ios_ios_static_routing/iosv/" + ROUTER, "198.51.100.0/25", "203.0.113.7",
     "ip route 198.51.100.0 255.255.255.128 203.0.113.7",
     "1b4a92ea35d6efe17dfa346c5ca2da605052bc4087deafcd559ea8ce3839c72c"),
    ("iosxe", "17.18.2", "ios_xe_static_routing/" + ROUTER, "198.51.100.128/27", "198.51.100.2",
     "ip route 198.51.100.128 255.255.255.224 198.51.100.2",
     "37fa549a9b9d115897f04e20d55c7679ceee54ea2010e92c1840bfc3d4e57158"),
    ("nxos", "9.3(12)", NXOS, "198.51.100.0/24", "192.0.2.250",
     "ip route 198.51.100.0/24 192.0.2.250",
     "4bc33749fd6f48bdfdad81be849c0e06cd4f9e1005854f7f6f555acd7c209086"),
], ids=["ios", "iosxe", "nxos"])
def test_first_static_route_plan(tmp_path, platform, firmware, snapshot, prefix, hop, command, digest):
    document = plan(tmp_path, platform, firmware, snapshot, table="static-route", op="create",
                    key=prefix, changes={"next-hop": hop})
    assert document["commands"] == ["configure terminal", command, "end"]
    assert document["inverse"] == ["configure terminal", "no " + command, "end"]
    assert document["plan_sha256"] == digest
