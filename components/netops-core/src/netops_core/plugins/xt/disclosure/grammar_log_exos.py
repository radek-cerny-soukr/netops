"""Strict projection of Switch Engine memory-buffer log records."""

import re

from netops_core.disclosure_strict.markers import LOG_BODY, OPAQUE_LINE, contains_placeholder
from netops_core.disclosure_strict.projection import hide, keep, values

# ExtremeXOS and Switch Engine EMS Messages Catalogs, v33.6.x and v33.7.x:
# https://documentation.extremenetworks.com/ExtremeXOS%20and%20Switch%20Engine%20v33.6.x%20EMS%20Messages%20Catalog/
# https://documentation.extremenetworks.com/ExtremeXOS%20and%20Switch%20Engine%20v33.7.x%20EMS%20Messages%20Catalog/
_EVENTS = frozenset({
    "vlan.msgs.portLinkStateUp", "vlan.msgs.portLinkStateDown",
    "BGP.RIBMgr.CnctFSMStateChg", "ospf.neighbor.ChgState", "OSPFv3.ProtoMgr.NMNbrFSMStateChg",
    "ISIS.NFSM.AdjChg", "STP.State.Topology", "STP.State.PortRole", "vlan.dad.IPv6AddrDup",
    "VSM.RmtMLAGPeerDown", "VSM.RmtMLAGPeerUp", "VSM.RmtMLAGPortDown", "VSM.RmtMLAGPortUp",
    "VSM.LocMLAGPortDown", "VSM.LocMLAGPortUp",
    "FDB.MACLocking.FirstArrvLrnLmtExcd", "vlan.msgs.PortLinkFlapActDsblPort",
    "POE.port_delivering", "POE.port_fault", "POE.port_state",
    "POE.power_cleared", "POE.power_denied", "POE.power_exceeded",
})
_HEADER = re.compile(
    r"(?:0[1-9]|1[0-2])/(?:0[1-9]|[12][0-9]|3[01])/[0-9]{4}[ \t]+"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?[ \t]+"
    r"<(?:Crit|Erro|Warn|Noti|Info|Summ|Verb|Data):(?P<event>[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)>"
    r"[ \t]*(?:Msg from (?:Master|Slot [0-9]+)[ \t]*:[ \t]*)?"
)


class ExosLog:
    name = "log_exos"
    platforms = ("exos",)
    kinds = frozenset({"log"})
    tables = {"header": _HEADER.pattern, "events": _EVENTS}

    def decide(self, lines, kind, meta):
        for number, line in enumerate(lines):
            header = _HEADER.match(line)
            if header is None:
                yield hide(number, reason="unrecognized-log", marker=OPAQUE_LINE)
                continue
            if header.end() == len(line) or (header["event"] in _EVENTS and not contains_placeholder(line)):
                yield keep(number, "network-log")
                continue
            yield values(number, header[0] + LOG_BODY, "log-body")


GRAMMAR = ExosLog()
