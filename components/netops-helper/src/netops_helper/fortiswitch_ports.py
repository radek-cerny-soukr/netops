"""Managed port readers with the Helper's slot and scope checks."""
from . import plugin_host

__getattr__ = plugin_host.shim(globals(), "table.ports", "fortinet")


def request(table, parameters, vlan_id, mac, ip, interface):
    return plugin_host.plugin_call("fortiswitch_ports.request", "fortinet", dict(
        table=table, parameters=parameters, vlan_id=vlan_id, mac=mac, ip=ip, interface=interface))


def parse(table, text):
    return plugin_host.plugin_call("fortiswitch_ports.parse", "fortinet", dict(table=table, text=text))


def port_config(text):
    return plugin_host.plugin_call("table.port_config", "fortinet", dict(text=text))


def vlan_ids(text):
    return plugin_host.plugin_call("fortiswitch_ports.vlan_ids", "fortinet", dict(text=text))


def read_vlan(auth, parameters, read):
    return plugin_host.plugin_call("fortiswitch_ports.read_vlan", "fortinet",
                                   dict(auth=auth, parameters=parameters, read=read))
