"""Strict projection of Junos system log records."""

import re

from netops_core.disclosure_strict.markers import LOG_BODY, OPAQUE_LINE, contains_placeholder
from netops_core.disclosure_strict.projection import hide, keep, values

# Juniper System Log Explorer, Junos OS 26.2R1:
# https://apps.juniper.net/syslog-explorer/?rel=26.2R1&sw=Junos+OS
# Juniper KB33414 documents the kernel duplicate IPv4 message:
# https://supportportal.juniper.net/s/article/Syslog-Message-KERN-ARP-DUPLICATE-ADDR-or-KERN-ARP-ADDR-CHANGE
_EVENTS = {
    "mib2d": frozenset({"SNMP_TRAP_LINK_UP", "SNMP_TRAP_LINK_DOWN"}),
    "snmpd": frozenset({"SNMP_TRAP_LINK_UP", "SNMP_TRAP_LINK_DOWN"}),
    "rpd": frozenset({
        "RPD_BGP_NEIGHBOR_STATE_CHANGED", "RPD_OSPF_NBRUP", "RPD_OSPF_NBRDOWN",
        "RPD_ISIS_ADJUP", "RPD_ISIS_ADJDOWN",
    }),
    "kernel": frozenset({"KERN_ARP_DUPLICATE_ADDR"}),
    "fpc": frozenset({"L2ALM_DUPLICATE_IP_ADDR"}),
    "eswd": frozenset({"ESWD_STP_STATE_CHANGE_INFO", "ESWD_MAC_LIMIT_EXCEEDED"}),
    "l2cpd": frozenset({"L2CPD_XSTP_ROOT_PROTECT_IN_EFFECT", "L2CPD_XSTP_ROOT_PROTECT_CLEARED"}),
    "l2ald": frozenset({
        "L2ALD_MAC_LIMIT_EXCEEDED_BLOCK", "L2ALD_MAC_LIMIT_EXCEEDED_IF", "L2ALD_MAC_LIMIT_IF_RECOVERY",
    }),
    "chassisd": frozenset({"CHASSISD_FPC_POE_ENABLED", "CHASSISD_FPC_POE_DISABLED"}),
}

# Junos standard format with optional explicit priority, year, and subseconds.
# https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/system-logging-on-a-single-chassis-system.html
_CLOCK = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?"
_TAG = r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"
_PRIORITY = r"%[A-Z][A-Z0-9]*-[0-7]"
_HOST = r"(?:[A-Za-z0-9][A-Za-z0-9_.-]*[ \t]+)?"
_LOCAL = re.compile(
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[ \t]+(?:0?[1-9]|[12][0-9]|3[01])[ \t]+"
    rf"{_CLOCK}(?:[ \t]+[0-9]{{4}})?[ \t]+"
    rf"(?:{_HOST}(?P<fpc>fpc[0-9]+)[ \t]+|{_HOST}(?P<process>/?[a-z][a-z0-9_.-]*)(?:\[[0-9]+\])?:[ \t]*)"
    rf"(?:(?:{_PRIORITY}-)?(?P<tag>{_TAG}):[ \t]*|{_PRIORITY}:[ \t]*)?"
)
_STRUCTURED = re.compile(
    r"<(?:[0-9]{1,2}|1[0-8][0-9]|19[01])>1 "
    rf"[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T{_CLOCK}(?:Z|[+-][0-9]{{2}}:[0-9]{{2}}) "
    rf"[A-Za-z0-9_.-]+ (?P<process>[a-z][a-z0-9_.-]*|-) (?:[0-9]+|-) (?P<tag>{_TAG}|-) "
)


class JunosLog:
    name = "log_junos"
    platforms = ("juniper_junos", "juniper_junos_els")
    kinds = frozenset({"log"})
    tables = {"headers": (_LOCAL.pattern, _STRUCTURED.pattern), "events": _EVENTS}

    def decide(self, lines, kind, meta):
        for number, line in enumerate(lines):
            header = _LOCAL.match(line) or _STRUCTURED.match(line)
            if header is None:
                yield hide(number, reason="unrecognized-log", marker=OPAQUE_LINE)
                continue
            process = (header["process"] or "fpc").removeprefix("/")
            if header.end() == len(line) or (
                header["tag"] in _EVENTS.get(process, ()) and not contains_placeholder(line)
            ):
                yield keep(number, "network-log")
                continue
            yield values(number, header[0] + LOG_BODY, "log-body")


GRAMMAR = JunosLog()
