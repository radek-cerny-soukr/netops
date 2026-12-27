"""Exercise each native proxy layer in isolation from the Helper."""

import subprocess
import sys
from types import SimpleNamespace

import pytest


def check_arista():
    from netops_core.plugins.ar.read import hproxy as rules
    from netops_core.plugins.ar.read.query_catalog.arista import LOGGING_STATUS_COMMAND, QUERIES
    from netops_core.read.authorize import ScopeRefused

    profile = "arista_eos"
    assert rules._ROLE_PATTERNS == rules._TOKEN_PATTERNS
    assert rules._KIND_INVENTORY == dict.fromkeys(rules._TOKEN_PATTERNS, "interfaces")
    assert rules._SLOT_RULES == rules._DNS_NAME_KINDS == {"eos_dns_name"}
    assert rules._LOG_WINDOW_LIMITS == {"eos_log_minutes": 9999}
    assert rules._validate_query_command(profile, LOGGING_STATUS_COMMAND)
    assert not rules._validate_query_command("cisco_ios", LOGGING_STATUS_COMMAND)
    assert rules._validate_query_catalogs(profile, "log_messages_last", QUERIES["log_messages_last"])
    with pytest.raises(ValueError, match="member Ethernet interface"):
        rules._validate_slot("Port-Channel1", "eos_lacp_interface")
    assert rules._validate_role_arguments("port_rates", None, {})
    assert rules._validate_role_arguments("mac_entry", "Ethernet1", {})
    assert not rules._validate_role_arguments("mac_entry", None, {})
    assert rules._validate_role_arguments("neighbor_l3", None, {"address_family": "ipv6"})
    assert not rules._validate_role_arguments("neighbor_l3", None, {"address_family": "ipv6", "vrf": "blue"})
    with pytest.raises(ScopeRefused) as refused:
        rules._authorize(profile, "mac_entry", "mac_table_interface", {"interface": "Ethernet1"},
                         SimpleNamespace(enabled_queries=("mac_table",)))
    assert refused.value.data == {"field": "enabled_queries", "queries": ["mac_table_interface"]}
    assert rules._role_rate_cost[profile] == 5
    assert rules._config_diff_mode == (profile,)


def check_juniper():
    from netops_core.plugins.ju.read import hproxy as rules
    from netops_core.read.authorize import ScopeRefused
    from netops_core.read.query import LITERAL

    profile = "juniper_junos"
    assert rules._ROLE_PATTERNS == rules._TOKEN_PATTERNS
    assert rules._LOG_INVENTORY == dict.fromkeys(rules.PLAIN_TEMPLATE_KINDS, LITERAL)
    assert rules._KIND_INVENTORY["junos_filter_interface"] == "interfaces"
    for inventory, kind in rules._INVENTORY_KINDS.items():
        assert rules._KIND_INVENTORY[kind] == inventory
    assert rules._refused_slot("det", "junos_vlan_name")
    with pytest.raises(ValueError, match="reserved Junos VLAN selector"):
        rules.refuse_reserved("Det", "junos_vlan_name")
    assert rules._render_slots("ge-0/0/1.0", "junos_filter_interface") == "ge-0/0/1 unit 0"
    assert rules._validate_query_command(profile, "show version | no-more") == "show version"
    with pytest.raises(RuntimeError, match="extra pipe"):
        rules._validate_query_command(profile, "show version | count | no-more")
    with pytest.raises(ValueError, match="at most seven days"):
        rules.render_read_query(profile, "log_history", {"start": "2026-01-01T00:00:00", "end": "2026-01-09T00:00:00"})
    section = SimpleNamespace(enabled_queries=("log_history",), read_inventory={})
    for query, field in (("log_history", "enabled_queries"), ("interface_firewall_filter", "config_access")):
        with pytest.raises(ScopeRefused) as refused:
            rules._authorize(profile, query, section)
        assert refused.value.data == {"field": field}
    assert rules._role_rate_cost("ssh_read", {"platform": profile, "query": "log_history"}, section) == 2
    assert rules._role_rate_cost("config_diff", {
        "platform": profile, "base_snapshot": "rollback:1", "other_snapshot": "running"}, section) == 3
    for platform, enabled, expected in ((profile, ("vlans",), False), ("juniper_junos_els", (), False),
                                        ("juniper_junos_els", ("vlans",), True)):
        target = SimpleNamespace(catalog_platform=lambda: platform, enabled_queries=enabled)
        assert rules.mac_vlan_read(target, {"table": "mac_entry"}) is expected


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_isolated_layer(family):
    subprocess.run([sys.executable, "-B", __file__, family], check=True, timeout=120)


if __name__ == "__main__":
    from netops_core import plugins

    family = sys.argv[1]
    {"ar": check_arista, "ju": check_juniper}[family]()
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
    assert all(name.split(".")[2] == family for name in sys.modules if name.startswith("netops_core.plugins."))
