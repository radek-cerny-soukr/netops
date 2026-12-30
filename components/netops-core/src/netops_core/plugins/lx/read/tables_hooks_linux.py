"""Linux hooks of the common table dispatcher (`netops_core.read.tables`), asked by the adapter object of the role.

A hook that answers None says the rule is not of Linux. `s` holds the services of the dispatcher, `ask` the request."""
from __future__ import annotations


def optional_fields():
    return {'linux': {'interface': {'vlan_id', 'trunk'},
                      'ip_interface': {'admin_status'},
                      'neighbor_l3': {'vlan_id'},
                      'system_support': {'system', 'version', 'major', 'base', 'build', 'network_manager', 'problem'}}}


def table_request(s, ask):
    if ask.profile == 'linux' and ask.table == 'interface' and ask.interface is not None:
        if any(value is not None for value in (ask.vlan_id, ask.mac, ask.ip, ask.managed_switch)):
            raise ValueError('filter does not apply to this table')
        return 'interface_link', {'interface': s.validate_slot(ask.interface, 'interface')}, {}
    return None


def interface_namer(s, ask):
    return s.linux_tables.name if ask.profile == 'linux' else None


def query_override(s, ask):
    if (ask.profile == 'linux' and ask.table == 'interface' and ask.enabled_queries is not None
            and s.linux_tables.LINK_JSON in ask.enabled_queries):
        # The enrolled JSON link read adds MTU and bond kind, mode, members and member state with the same
        # single device read; without it the brief `links` read stays the source.
        return (s.linux_tables.LINK_JSON,)
    return None
