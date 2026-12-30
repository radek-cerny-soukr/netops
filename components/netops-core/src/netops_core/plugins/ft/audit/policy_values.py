"""FortiOS audit policy values, checked in document validation order."""

import re


def validate_policy(data, *, require, names, networks, max_items):
    def ipv4_networks(value):
        for network in networks(value):
            require(network.version == 4, "only IPv4 policy networks are supported")

    if "protected_groups" in data:
        require(names(data["protected_groups"]), "invalid protected object list")
    if "address_networks" in data:
        ipv4_networks(data["address_networks"])
    if "dhcp_networks" in data:
        require(isinstance(data["dhcp_networks"], dict) and len(data["dhcp_networks"]) <= max_items,
                "dhcp_networks must map server IDs to networks")
        for server, values in data["dhcp_networks"].items():
            require(isinstance(server, str) and re.fullmatch(r"[1-9][0-9]{0,9}", server), "invalid DHCP server ID")
            ipv4_networks(values)
