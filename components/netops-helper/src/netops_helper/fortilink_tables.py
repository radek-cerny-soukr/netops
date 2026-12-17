"""FortiLink reader signatures used by the Helper and its table registries."""
from . import plugin_host

__getattr__ = plugin_host.shim(globals(), "table.link", "fortinet")


def spanning_tree(table, text):
    return plugin_host.plugin_call("table.link.spanning_tree", "fortinet", dict(table=table, text=text))


def transceivers(table, text):
    return plugin_host.plugin_call("table.link.transceivers", "fortinet", dict(table=table, text=text))


def read_lag(auth, parameters, read):
    return plugin_host.plugin_call("table.link.read_lag", "fortinet", dict(auth=auth, parameters=parameters, read=read))


def unavailable_vlan(auth, parameters, read):
    return plugin_host.plugin_call("table.link.unavailable_vlan", "fortinet",
                                   dict(auth=auth, parameters=parameters, read=read))


def finalized(query, command, text, result):
    return plugin_host.plugin_call("table.link.finalized", "fortinet", dict(
        query=query, command=command, text=text, result=result))


def lag_rows(text, command):
    return plugin_host.plugin_call("table.link.lag_rows", "fortinet", dict(text=text, command=command))
