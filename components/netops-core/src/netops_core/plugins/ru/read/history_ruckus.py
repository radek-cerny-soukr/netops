"""The Ruckus part of the snapshot history and of the planned identity reads; `platform` is the catalogue name."""

# The platforms whose identity query is part of a planned read.
IDENTITY_PLATFORMS = frozenset({"ruckus_unleashed"})


def wifi_clients_availability(platform):
    return None if platform == "ruckus_unleashed" else "unsupported_platform"


def wifi_clients_step(kind, platform):
    """The planned step of the client snapshot on an Unleashed controller, or None."""
    if wifi_clients_availability(platform) is None:
        return {"id": kind.name, "tool": "ssh_read", "arguments": {"platform": platform, "query": "clients"}}
    return None
