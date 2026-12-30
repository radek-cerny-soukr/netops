"""Reviewed CLI templates that can be activated only with a qualified table parser."""
from netops_core.api import Family
from netops_core.registry import layer

from .. import deferred


@deferred.once
def _candidates():
    return {
        **layer(Family.JUNIPER, "read.htab").CANDIDATES,
        **layer(Family.FORTINET, "read.catalog_rules").CANDIDATES,
    }


__getattr__ = deferred.attributes(__name__, CANDIDATES=_candidates)
