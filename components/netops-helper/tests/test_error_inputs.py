"""Inventory validation must name the field without echoing its contents."""
import pytest

from netops_helper import inventory as inv

MARK = "HELPER_INPUT_CANARY"
EGRESS = dict.fromkeys(inv.EGRESS_FIELDS, [])
POLICY = dict(schema_version=inv.POLICY_SCHEMA, profile=next(iter(inv.PROFILES)), backend=inv.BACKEND,
              bridge_name=inv.BRIDGE_NAME, network_name=inv.NETWORK_NAME, ipv6_mode=inv.IPV6_MODE,
              dns_resolvers=[], lan_cidrs=[])


@pytest.mark.parametrize("check, args", [
    (inv._checked_ports, ("ports", [MARK])),
    (inv._checked_port_ranges, ("ranges", [[MARK, 100]])),
    (inv._checked_egress, (dict(EGRESS, addresses=[MARK]),)),
    (inv._checked_egress, (dict(EGRESS, tls_server_names=[MARK]),)),
    (inv._checked_egress, (dict(EGRESS, allow_icmp=MARK),)),
    (inv._checked_platform, (MARK,)),
    (inv._checked_queries, (None, [[MARK]])),
    (inv._checked_read_inventory, ({"interfaces": [[MARK]]},)),
    (inv._checked_roots, ([MARK],)),
    (inv._checked_rate_limit, ({"requests": MARK, "window_seconds": 1},)),
    (inv._checked_role_boundary, (inv.ADMIN_BOUNDED_ROLE, "fortios", {"role_boundary": MARK})),
])
def test_inventory_error_omits_input(check, args):
    with pytest.raises(inv.InventoryError) as caught:
        check("device", *args)
    assert MARK not in str(caught.value)


@pytest.mark.parametrize("field, value", [
    ("schema_version", MARK), ("profile", MARK), ("backend", MARK),
    ("dns_resolvers", [MARK]), ("lan_cidrs", [MARK]),
])
def test_policy_error_omits_input(field, value):
    with pytest.raises(inv.InventoryError) as caught:
        inv.egress_policy({**POLICY, field: value})
    assert MARK not in str(caught.value)
