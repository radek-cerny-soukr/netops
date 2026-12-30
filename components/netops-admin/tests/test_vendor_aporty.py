"""Discovery identities at the boundary between the Cisco adapters and the shared port check."""

import pytest

from netops_admin import endpoint_neighbors as neighbors, plugin_host, port_guard as guard
from netops_admin.errors import Rejected


@pytest.mark.parametrize("roles, downstream, enabled, kind", [
    (["switch"], True, {"bridge"}, "switch"),
    (["switch", "bridge", "trans-bridge", "phone", "host", "igmp", "filtering", "supports-stp-dispute"],
     True, {"bridge"}, "switch"),
    (["switch", "unknown"], False, {"bridge"}, "switch"),
    (["bridge", "phone"], False, {"bridge"}, "switch"),
    (["switch", "router", "phone"], False, {"bridge", "router"}, "router"),
    (["router", "trans-bridge"], False, {"router"}, "router"),
    (["phone", "trans-bridge", "host"], False, {"telephone"}, "endpoint"),
    (["trans-bridge", "host"], False, {"wlan ap"}, "endpoint"),
    (["host"], False, {"station"}, "station"),
    (["unknown"], False, None, "unreadable"),
])
def test_confirmed_roles_in_plan_and_port_check(roles, downstream, enabled, kind):
    row = neighbors.identity("cdp", "id", "peer", roles)
    plan = {}
    neighbors.bind(plan, [row])
    assert list(row) == ["protocol", "chassis_id", "system_name", "capabilities"] + (
        ["neighbor_class"] if downstream else [])
    assert neighbors.valid(plan["port_impact"]["neighbors"], cdp=True)
    assert neighbors.approved_switch(plan) == ([row] if downstream else [])
    changed = dict(row)
    if downstream:
        del changed["neighbor_class"]
    else:
        changed["neighbor_class"] = neighbors.SWITCH_CLASS
    assert not neighbors.valid([changed], cdp=True)
    neighbor = guard.from_identity(row)
    assert neighbor.enabled == enabled
    assert enabled is None or isinstance(neighbor.enabled, frozenset)
    assert guard.classify(neighbor)[0] == kind
    assert guard.management_needed([row], 1, tagged=True) == (kind == "endpoint")


@pytest.mark.parametrize("value", ["CVTA phone port", "Switch Mystery", "Trans-Bridge", "Router Phone"])
def test_unconfirmed_cdp_is_refused_before_consent(value):
    discovery = plugin_host.cisco_layer("adapter.cisco_endpoint_neighbors")
    text = (f"Device ID: peer\nPlatform: Linux, Capabilities: {value}\n"
            "Interface: Gi0/1, Port ID (outgoing port): eth0\nPeer Source MAC: 0200.0000.0001\n")
    with pytest.raises(Rejected) as refused:
        discovery.cisco_endpoints(lambda command: text, "Gi0/1", 0, 1, str, nxos=True)
    assert refused.value.reason_codes == ["port_cdp_neighbor"]


@pytest.mark.parametrize("count", [1, 2])
def test_conflicting_neighbors_refused_even_with_consent(count):
    rows = [neighbors.identity("lldp", "peer", None, ["station"]),
            neighbors.identity("cdp", "peer", None, ["phone"])]
    plan = {"key": "Gi0/1", "endpoint_impact": "Gi0/1", "oneshot": {"action": "port-bounce"},
            "security_modes": {"admin_gate": "enforce"}}
    assert not guard.management_needed(rows, count, tagged=False)
    with guard.observing() as observation, pytest.raises(Rejected) as refused:
        neighbors.guard_switch(plan, count, rows, "port_uplink", tagged=False)
    assert refused.value.reason_codes == ["port_neighbor_ambiguous"]
    assert observation.count == count
    assert [n.enabled for n in observation.neighbors] == [{"station"}, {"telephone"}]


def test_lldp_does_not_load_cisco_adapters(monkeypatch):
    monkeypatch.setattr(plugin_host, "cisco_layer", lambda name: pytest.fail(name))
    row = neighbors.lldp_identity("Chassis ID: peer\nEnabled Capabilities: B,W", codes=True)
    assert guard.from_identity(row).enabled == {"bridge", "wlan ap"}
    assert guard.from_identity({}).enabled is None
    assert guard.capabilities("BRWS", "codes") == {"bridge", "router", "wlan ap", "station"}
    assert guard.capabilities("Br", "codes") is None
    with pytest.raises(ValueError, match="unknown capability style"):
        guard.capabilities("Br", "fabric_engine")
