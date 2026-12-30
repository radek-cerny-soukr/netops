"""Strict disclosure classes of FortiOS and FortiADC diagnostics."""

from netops_core.read.query import VISIBILITY_CLASSES

FACTS, CONFIG, LOG, OPAQUE = VISIBILITY_CLASSES

# The class of each diagnostic recipe per profile. Logs of a platform without a log grammar are opaque;
# a recipe whose output can carry free text (debug traces, packet decodes, HTTP answers, process lists,
# configuration) is opaque.
RECIPE_VISIBILITY = {
    "fortinet": {
        "ping": FACTS, "traceroute": FACTS, "speedtest": FACTS, "sessions": FACTS,
        "logs": LOG, "flow": OPAQUE, "sniffer": OPAQUE,
    },
    "fortiadc": {
        "ping": FACTS, "traceroute": FACTS, "nslookup": FACTS, "session_list": FACTS, "persistence_list": FACTS,
        "http_probe": OPAQUE, "health_check_verify": OPAQUE, "packet_capture": OPAQUE,
        "disk_usage": OPAQUE, "ntp_status": OPAQUE, "admin_sessions": OPAQUE,
        "system_event_logs": OPAQUE, "waf_attack_logs": OPAQUE, "health_check_event_logs": OPAQUE,
        "admin_event_logs": OPAQUE, "configuration_event_logs": OPAQUE, "slb_http_traffic_logs": OPAQUE,
        "slb_layer4_traffic_logs": OPAQUE,
    },
}
