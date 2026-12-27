"""Reviewed CLI templates that can be activated only with a qualified table parser."""
from netops_core.api import Family
from netops_core.registry import layer

from .. import deferred
from .model import Query, Slot

_MANAGED = {"managed_switch": Slot("managed_switches", "managed_switch_serial")}


@deferred.once
def _candidates():
    return {
        **layer(Family.JUNIPER, "read.htab").CANDIDATES,
        "fortinet": {
            "switch_stp": Query("diagnose switch-controller switch-info stp {managed_switch} 0",
                                _MANAGED, "FortiLink common spanning tree of one managed switch.", visibility="opaque"),
            "switch_modules": Query("diagnose switch-controller switch-info modules summary {managed_switch}",
                                    _MANAGED, "Transceiver summary of one managed switch.", visibility="opaque"),
        },
    }


__getattr__ = deferred.attributes(__name__, CANDIDATES=_candidates)
