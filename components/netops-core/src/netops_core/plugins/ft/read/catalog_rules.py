"""Private FortiLink reads requiring a qualified table parser."""

from netops_core.read.query import Query, Slot

_MANAGED = {"managed_switch": Slot("managed_switches", "managed_switch_serial")}

CANDIDATES = {
    "fortinet": {
        "switch_stp": Query("diagnose switch-controller switch-info stp {managed_switch} 0",
                            _MANAGED, "FortiLink common spanning tree of one managed switch.", visibility="opaque"),
        "switch_modules": Query("diagnose switch-controller switch-info modules summary {managed_switch}",
                                _MANAGED, "Transceiver summary of one managed switch.", visibility="opaque"),
    },
}
