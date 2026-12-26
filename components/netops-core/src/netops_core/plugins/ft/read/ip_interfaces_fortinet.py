"""IPv4 interfaces of FortiOS as the Helper asks for them."""
from __future__ import annotations


def fortinet(table, text, *, plugin_host):
    """FortiOS `get system interface` (the rule is `fortios_routes.fortinet` of the plugin)."""
    return plugin_host.plugin_call('fortios_routes.fortinet', 'fortinet', dict(table=table, text=text))
