"""Only the two documents written by configure helper are portable."""
from netops_core import platforms


def platform(value):
    """The canonical ID of an inventory target: an OS ID or an alias of the one platforms table, mapped as the
    inventory loader reads it (extreme_exos -> exos); None outside the table."""
    try:
        return platforms.normalize(value)
    except platforms.PlatformError:
        return None


def collect(directory, read_json, read_vault):
    inventory = read_json(directory / "inventory.json")
    # The export carries canonical IDs; a value outside the table stays as it is and the import refuses it.
    for device in inventory.get("devices", []) if isinstance(inventory, dict) else ():
        if isinstance(device, dict) and platform(device.get("platform")) is not None:
            device["platform"] = platform(device["platform"])
    return {"inventory": inventory, "vault": read_vault(directory), "files": {}}
