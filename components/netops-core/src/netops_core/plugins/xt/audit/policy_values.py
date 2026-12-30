"""Switch Engine audit policy values for VLANs, member ports and descriptions."""


def validate_policy(data, *, require, valid_names, valid_port, max_items):
    if "vlan_tags" in data:
        ranges = data["vlan_tags"]
        require(isinstance(ranges, list) and 0 < len(ranges) <= max_items, "vlan_tags must be nonempty")
        for pair in ranges:
            require(isinstance(pair, list) and len(pair) == 2 and all(type(v) is int for v in pair)
                    and 1 <= pair[0] <= pair[1] <= 4094, "invalid VLAN tag range")
    if "port_vlans" in data:
        mapping = data["port_vlans"]
        require(isinstance(mapping, dict) and len(mapping) <= max_items, "invalid port_vlans")
        for port, modes in mapping.items():
            require(isinstance(port, str) and valid_port(port),
                    "invalid policy port")
            require(isinstance(modes, dict) and set(modes) == {"tagged", "untagged"}
                    and all(valid_names(names) for names in modes.values()), "invalid port VLAN allowlist")
    if "description_glob" in data:
        require(isinstance(data["description_glob"], str) and 0 < len(data["description_glob"]) <= 128,
                "description_glob must be a bounded glob")
