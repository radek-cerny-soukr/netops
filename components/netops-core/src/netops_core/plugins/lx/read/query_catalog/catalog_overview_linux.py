"""Linux overview query declarations."""

from netops_core.read.query import NO_SLOTS, Query

QUERIES = {
    "overview_dmi_model": Query(
        "cat /sys/class/dmi/id/product_name", NO_SLOTS, "Show the DMI product name.", visibility="opaque",
    ),
    "overview_proc_uptime": Query(
        "cat /proc/uptime", NO_SLOTS, "Show uptime and idle time in seconds.", visibility="opaque",
    ),
    "overview_proc_stat": Query(
        "cat /proc/stat", NO_SLOTS, "Show cumulative kernel activity, including CPU times in clock ticks.", visibility="opaque",
    ),
    "overview_link_statistics": Query(
        "ip -s -d -j link show", NO_SLOTS,
        "Show interface flags, link state, link kind, bond mode and membership, and cumulative counters as JSON.",
        high_volume=True, visibility="facts",
    ),
}
