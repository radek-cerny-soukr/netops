"""Managed switch selectors and parsers bound to the Helper's services."""
from . import plugin_host

__getattr__ = plugin_host.shim(globals(), "table.managed", "fortinet")


def parameters(profile, table, managed_switch):
    return plugin_host.plugin_call("switch_managed.parameters", "fortinet", dict(
        profile=profile, table=table, managed_switch=managed_switch))


def parse(table, text):
    return plugin_host.plugin_call("switch_managed.parse", "fortinet", dict(table=table, text=text))


def supported_tables():
    return plugin_host.plugin_call("table.supported", "fortinet", {})


def routes(table, text, *, lookup=False):
    return plugin_host.plugin_call("switch_managed.routes", "fortinet", dict(table=table, text=text, lookup=lookup))
