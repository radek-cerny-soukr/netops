"""IPv4 interfaces of FortiOS as the Helper asks for them."""
from __future__ import annotations

QUERIES = {'fortinet': 'system_interfaces'}


def parsers(parse):
    return dict.fromkeys(QUERIES, parse)


def fortinet(table, text, *, plugin_call):
    """FortiOS `get system interface` (the rule is `fortios_routes.fortinet` of the plugin)."""
    return plugin_call('fortios_routes.fortinet', 'fortinet', dict(table=table, text=text))
