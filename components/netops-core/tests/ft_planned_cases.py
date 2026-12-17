"""Inputs of the planned-read tests (shared with the one-off parity capture against the original reader)."""

LAG_FLAGS = (("P", "bundled"), ("D", "down"), ("I", "standalone"), ("H", "hot-standby"), ("s", "suspended"))
PORTS = {"Gi0/1": "GigabitEthernet0/1", "Gi0/2": "GigabitEthernet0/2", "port1": "port1", "port2": "port2"}

PLANS = [
    ("sw1", "cisco_ios", {
        "lag": [{"name": "Po1", "active_members": ["Gi0/1", "Gi0/2"]},
                {"name": "Po2", "active_members": ["Gi0/1"]},
                {"name": "Po9", "active_members": ["Gi0/1"]}],
        "vlan": [{"port": "Gi0/1", "vlan_id": 10, "membership": "tagged"},
                 {"port": "Gi0/2", "vlan_id": 10, "membership": "untagged"}],
        "poe": [{"port": "Gi0/1", "min_w": 2.0, "max_w": 15.4}]}),
    ("fg1", "fortinet", {
        "lag": [{"name": "agg_x", "active_members": ["port1", "port2"], "managed_switch": "S1"}],
        "vlan": [{"port": "port1", "vlan_id": 20, "membership": "tagged", "managed_switch": "S1"}],
        "poe": [{"port": "port2", "min_w": 1, "max_w": 3, "managed_switch": "S1"}]}),
]

_COMPLETE = {"complete": True}


def payloads():
    members = [{"port": "Gi0/1", "state": "bundled"}, {"port": "Gi0/2", "state": "bundled"}]
    return {
        ("sw1", "lag", None, None): {"status": "ok", "coverage": _COMPLETE, "has_more": False, "records": [
            {"name": "Po1", "members": members},
            {"name": "Po2", "members": [{"port": "Gi0/1", "state": "down"}, {"port": "Gi0/1", "state": "bundled"}]}]},
        ("sw1", "port_vlan", "Gi0/1", None): {"status": "ok", "coverage": _COMPLETE, "has_more": False, "records": [
            {"port": "Gi0/1", "tagged_vlans": [10], "access_vlan": None, "native_vlan": None}],
            "firmware_support": {"state": "tested"}},
        ("sw1", "port_vlan", "Gi0/2", None): {"status": "ok", "coverage": _COMPLETE, "has_more": False, "records": [
            {"port": "Gi0/2", "tagged_vlans": [10], "access_vlan": None, "native_vlan": None}]},
        ("sw1", "poe_port", "Gi0/1", None): {"status": "ok", "coverage": _COMPLETE, "has_more": False, "records": [
            {"port": "Gi0/1", "power_w": 7.5}]},
        ("fg1", "lag", "agg_x", "S1"): {"status": "ok", "coverage": _COMPLETE, "has_more": False, "records": [
            {"name": "agg_x", "members": [{"port": "port1", "state": "bundled"}, {"port": "port2", "state": "down"}]}]},
        ("fg1", "port_vlan", "port1", "S1"): {
            "status": "ok", "source": "configuration", "has_more": False,
            "coverage": {"complete": False, "missing_fields": ["oper_status"]},
            "records": [{"port": "port1", "tagged_vlans": [], "access_vlan": None, "native_vlan": None,
                         "untagged_vlans": [20]}]},
        ("fg1", "poe_port", "port2", "S1"): {"status": "timeout", "coverage": {"complete": False}, "has_more": False,
                                             "records": []},
    }


STATUS_OK = "Version: FortiGate-60F v8.0.2,build0251,260101 (GA)\nSerial-Number: FGTEXAMPLE0000001\n"
STATUS_OLD = "Version: FortiGate-60F v7.4.1,build2463,230101 (GA)\n"
STATUS_BAD = "Hostname: x\n"
