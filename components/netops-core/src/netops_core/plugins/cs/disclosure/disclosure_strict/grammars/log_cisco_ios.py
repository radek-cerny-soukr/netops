"""Cisco IOS and IOS XE log buffer (``show logging``) in the strict view.

Record: ``[<seq>: ][*|.]<time stamp>: [<origin>: ]%FACILITY-SEVERITY-MNEMONIC: <body>``.  The time stamp is a
date (optionally with the year and a time zone, ``service timestamps log datetime``), an ISO date or the uptime
(``service timestamps log uptime``); without ``service timestamps`` the record starts at the tag.  The logging
summary that ``show logging`` prints before ``Log Buffer`` and continuation lines are not records.
"""

from __future__ import annotations

from netops_core.disclosure.strict_log import (
    ADDRESS, CLOCK, HOST, IF, IPV4, IPV6, ISO_STAMP, MAC, MONTH, NAME, NUMBER, REASON, TAG, LogGrammar,
)

PLATFORMS = ("cisco_ios", "cisco_xe")

_STAMP = (rf"(?:(?:[0-9]{{4}} )?{MONTH} +[0-9]{{1,2}}(?: [0-9]{{4}})? {CLOCK}(?: [A-Z][A-Za-z0-9+_-]{{0,9}})?"
          rf"|{ISO_STAMP}|[0-9]{{1,4}}:[0-9]{{2}}:[0-9]{{2}}|(?:[0-9]{{1,3}}[ywdhm]){{1,4}})")
HEADER = rf"(?:[0-9]{{1,10}}: +)?(?:[*.]?{_STAMP}: +)?(?:{HOST}: +)?{TAG} *(?P<body>.*)"

_STP_INSTANCE = r"(?:VLAN|MST|vlan |instance )?[0-9]{1,4}"

# Network states whose body stays visible, with the message text of the Cisco IOS XE System Message Guide
# (Cisco IOS XE 17.x, https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/system-messages/) and the Cisco IOS
# Software System Message Guide 15.x (same facilities and texts).  Checked against the IOSv 15.9(3)M12, IOSvL2
# 15.2 and IOL XE 17.18.2 log captures of the Helper fixtures (LINK, LINEPROTO, OSPF).
BODIES = {
    # Link and line protocol.
    "LINK-UPDOWN": rf"Interface {IF}, changed state to (?:up|down|administratively down)",
    "LINK-CHANGED": (rf"Interface {IF}, changed state to "
                     r"(?:up|down|administratively down|reset|deleted|initializing|testing)"),
    "LINEPROTO-UPDOWN": rf"Line protocol on Interface {IF}, changed state to (?:up|down)",
    # Routing adjacencies: BGP, OSPFv2/v3, IS-IS.
    "BGP-ADJCHANGE": rf"neighbor \*?{ADDRESS}(?: (?:vpn )?vrf {NAME})? (?:Up|Down|Idle|Active)(?: {REASON})?",
    "BGP_SESSION-ADJCHANGE": rf"neighbor \*?{ADDRESS}(?: (?:vpn )?vrf {NAME})? {REASON}",
    "OSPF-ADJCHG": rf"Process {NUMBER}, Nbr {IPV4} on {IF} from [A-Z0-9_-]{{1,16}} to [A-Z0-9_-]{{1,16}}, {REASON}",
    "OSPFv3-ADJCHG": (rf"Process {NUMBER},(?: [A-Za-z0-9 ]{{1,32}},)? Nbr {IPV4} on {IF} from [A-Z0-9_-]{{1,16}}"
                      rf" to [A-Z0-9_-]{{1,16}}, {REASON}"),
    "CLNS-ADJCHANGE": (rf"ISIS: Adjacency to [A-Za-z0-9_.-]{{1,64}} \({IF}\)(?: \((?:L1|L2|L1L2)\))?"
                       rf"(?: (?:IPv4|IPv6))? (?:Up|Down|Init)(?:, {REASON})?"),
    # Spanning tree topology and port roles.
    "SPANTREE-ROOTCHANGE": (rf"Root Changed for {_STP_INSTANCE}: New Root Port is (?:{IF}|None)\. "
                            rf"New Root Mac Address is {MAC}"),
    "SPANTREE-PORT_STATE": rf"Port {IF} instance {NUMBER} moving from [a-z]{{1,16}} to [a-z]{{1,16}}",
    "SPANTREE-TOPOTRAP": rf"Topology Change Trap for {_STP_INSTANCE}",
    "SPANTREE-BLOCK_BPDUGUARD": rf"Received BPDU on port {IF} with BPDU Guard enabled\. Disabling port\.",
    "SPANTREE-ROOTGUARD_BLOCK": rf"Root guard blocking port {IF} on {_STP_INSTANCE}\.",
    "SPANTREE-ROOTGUARD_UNBLOCK": rf"Root guard unblocking port {IF} on {_STP_INSTANCE}\.",
    "SPANTREE-LOOPGUARD_BLOCK": rf"Loop guard blocking port {IF} on {_STP_INSTANCE}\.",
    "SPANTREE-LOOPGUARD_UNBLOCK": rf"Loop guard unblocking port {IF} on {_STP_INSTANCE}\.",
    # Duplicate addresses.
    "IP-DUPADDR": rf"Duplicate address {IPV4} on {IF}, sourced by {MAC}",
    "IPV6_ND-DUPLICATE": rf"Duplicate address {IPV6} on {IF}",
    # Port security and err-disable.
    "PORT_SECURITY-PSECURE_VIOLATION": rf"Security violation occurred, caused by MAC address {MAC} on port {IF}\.",
    "PM-ERR_DISABLE": (rf"[A-Za-z0-9_ -]{{1,40}} error detected on {IF}, putting {IF} in err-disable state"
                       rf"(?: \(vlan [0-9]{{1,4}}\))?"),
    "PM-ERR_RECOVER": rf"Attempting to recover from [A-Za-z0-9_ -]{{1,40}} err-disable state on {IF}",
    # Power over Ethernet.
    "ILPOWER-DETECT": rf"Interface {IF}: Power Device detected: [A-Za-z0-9 ]{{1,32}}",
    "ILPOWER-POWER_GRANTED": rf"Interface {IF}: Power granted",
    "ILPOWER-IEEE_DISCONNECT": rf"Interface {IF}: PD removed",
    "ILPOWER-ILPOWER_POWER_DENY": rf"Interface {IF}: inline power denied\. Reason: [A-Za-z ]{{1,64}}",
}

GRAMMAR = LogGrammar("log-cisco-ios", PLATFORMS, HEADER, BODIES, body_suffix=r"[ ]*")
