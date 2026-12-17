"""Helper signatures for the FortiGate readers registered by the plugin."""
from functools import wraps

from . import plugin_host

_attribute = plugin_host.shim(globals(), "table.gate", "fortinet")
_PARSER_SERVICES = dict.fromkeys(
    ("physical", "lldp", "vlans", "bridge", "bgp_peers", "ospf_neighbors", "local_stp_ports", "lag"), "tables"
) | {"local_switch_vlans": "port_vlan", "interface_errors": "port_errors"}


def __getattr__(name):
    service = _PARSER_SERVICES.get(name)
    if service is None:
        return _attribute(name)
    function = plugin_host.capability("table.gate." + name, "fortinet")

    @wraps(function)
    def parser(table, text):
        with plugin_host.converting():
            return function(table, text, **{service: getattr(plugin_host.host(), service)})

    globals()[name] = parser
    return parser


def register(parsers, *, physical_variants=()):
    # Called during tables import, before the full Helper host exists.
    from . import port_errors, port_vlan, tables
    with plugin_host.converting():
        return plugin_host.read_catalogue().register(
            parsers, tables=tables, port_vlan=port_vlan, port_errors=port_errors, physical_variants=physical_variants)


def policy_hits(rows):
    from .wifi_rest import RestError
    with plugin_host.converting():
        return plugin_host.capability("table.gate.policy_hits", "fortinet")(rows, RestError=RestError)


def request(table, vlan_id, mac, ip, interface, address_family=None):
    return plugin_host.plugin_call("table.gate.request", "fortinet", dict(
        table=table, vlan_id=vlan_id, mac=mac, ip=ip, interface=interface, address_family=address_family))


def vdom_configuration_view(text, vdom):
    return plugin_host.plugin_call("table.gate.vdom_configuration_view", "fortinet", dict(text=text, vdom=vdom))


def read_mac(auth, read):
    return plugin_host.plugin_call("table.gate.read_mac", "fortinet", dict(auth=auth, read=read))
