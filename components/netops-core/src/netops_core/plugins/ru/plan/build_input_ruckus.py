"""The Ruckus steps of the plan input of Admin.

The role calls a step at a fixed point and hands over the state `p` of the plan; what a step needs of the role is a
parameter."""

from netops_core.api import Rejected, VALUE_INVALID


def bind_modules(p, *, planning):
    """The planning module that every step of the plan reads from the state."""
    p.ruckus = planning()


def convert(p):
    if (p.platform == "ruckus" and p.profile.table == p.ruckus.TABLE and not p.undo
            and "passphrase-ref" in p.changes and p.changes["passphrase-ref"] is None):
        raise Rejected(["passphrase-ref must name a vault entry WLAN_PSK_<NAME>"], reason_codes=[VALUE_INVALID])
