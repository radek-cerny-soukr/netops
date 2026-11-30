from netops_admin import endpoint_neighbors, oneshot
from netops_core.port_protection import port_name


def test_switch_identity_requires_the_class_in_a_bound_plan():
    row = endpoint_neighbors.identity("lldp", "00:00:5e:00:53:a1", "lab-switch", ["bridge"])
    assert endpoint_neighbors.valid([row])
    del row["neighbor_class"]
    assert not endpoint_neighbors.valid([row])


def test_switch_return_criteria_are_idempotent():
    row = endpoint_neighbors.identity("lldp", "00:00:5e:00:53:a1", "lab-switch", ["bridge"])
    plan = {"port_impact": {"neighbors": [row]}}
    action = oneshot.off_on_plan("port-bounce", ["shutdown"], ["no shutdown"], pause=5, on_seconds=20)
    bound = oneshot.with_neighbor_return(action, plan)
    assert bound["criteria"]["on_seconds"] == 180
    assert oneshot.with_neighbor_return(bound, plan) == bound


def test_ios_and_iosxe_normalize_the_same_port_aliases():
    for name in ("Gi0/1", "GigabitEthernet 0/1.42", "Eth0/1", "Tw1/0/1"):
        assert port_name("ios", name) == port_name("iosxe", name)
