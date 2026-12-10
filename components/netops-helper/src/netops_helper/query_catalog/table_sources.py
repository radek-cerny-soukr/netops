"""Reviewed CLI templates that can be activated only with a qualified table parser."""
from .model import Query, Slot

_MANAGED = {"managed_switch": Slot("managed_switches", "managed_switch_serial")}

CANDIDATES = {
    "juniper_junos": {
        "non_els_srx_mac": Query("show ethernet-switching table | no-more", {}, "Non-ELS EX/SRX MAC table.", visibility="opaque"),
        "non_els_mx_mac": Query("show bridge mac-table | no-more", {}, "MX bridge MAC table.", visibility="opaque"),
        "non_els_srx_vlans": Query("show vlans | no-more", {}, "Non-ELS EX/SRX VLAN list.", visibility="opaque"),
        "non_els_mx_vlans": Query("show bridge domain extensive | no-more", {}, "MX bridge domain list.", visibility="opaque"),
        "non_els_stp_ports": Query("show spanning-tree interface | no-more", {}, "Non-ELS STP interfaces.", visibility="opaque"),
    },
    "fortinet": {
        "switch_stp": Query("diagnose switch-controller switch-info stp {managed_switch} 0",
                            _MANAGED, "FortiLink common spanning tree of one managed switch.", visibility="opaque"),
        "switch_modules": Query("diagnose switch-controller switch-info modules summary {managed_switch}",
                                _MANAGED, "Transceiver summary of one managed switch.", visibility="opaque"),
    },
}
