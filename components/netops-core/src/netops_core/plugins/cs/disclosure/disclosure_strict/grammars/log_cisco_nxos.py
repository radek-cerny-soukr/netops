"""Cisco NX-OS logfile (``show logging last N``) in the strict view.

Record: ``<yyyy Mon dd hh:mm:ss[.us]> [<zone>] [<host>] [%$ VDC-n %$ ]%FACILITY-SEVERITY-MNEMONIC: <body>``.  The body
of many records starts with the process instance (``ospf-29 [6025] (default) ...``).
"""

from __future__ import annotations

from netops_core.disclosure.strict_log import (
    ADDRESS, CLOCK, HOST, IF, IPV4, MAC, MONTH, NAME, NUMBER, REASON, TAG, LogGrammar,
)

PLATFORMS = ("cisco_nxos",)

_STAMP = rf"[0-9]{{4}} {MONTH} +[0-9]{{1,2}} {CLOCK}(?: [A-Z]{{2,5}})?"
HEADER = rf"{_STAMP} +(?:(?!%){HOST} +)?(?:%\$ VDC-[0-9]{{1,3}} %\$ +)?{TAG} *(?P<body>.*)"

_PROCESS = rf"[a-z0-9]{{1,8}}-{NAME} \[{NUMBER}\](?: \({NAME}\))?"
_DOWN = rf"Interface {IF} is down ?\([A-Za-z0-9 ,./:_-]{{1,80}}\)"
_IF_DOWN = ("ADMIN_DOWN", "CFG_CHANGE", "LINK_FAILURE", "NONE", "ERROR_DISABLED", "INACTIVE", "INTERFACE_REMOVED",
            "PARENT_ADMIN_DOWN", "PORT_CHANNEL_MEMBERS_DOWN", "CHANNEL_MEMBERSHIP_UPDATE_IN_PROGRESS",
            "CHANNEL_ADMIN_DOWN", "CHANNEL_ERR_DISABLED", "SUSPENDED_BY_MODE", "SUSPENDED_BY_SPEED",
            "SUSPENDED_BY_WIRE_SPEED", "VPC_PEER_LINK_DOWN")

# Network states whose body stays visible, with the message text of the Cisco Nexus 9000 Series NX-OS System
# Message Reference (9.3(x) and 10.x, https://www.cisco.com/c/en/us/support/switches/nexus-9000-series-switches/
# products-system-message-guides-list.html).  Checked against the Nexus 9300v 9.3(12) logfile captures of the
# Helper fixtures (ETHPORT, ETH_PORT_CHANNEL, OSPF DUPRID).  Several captures pad an address with spaces, so an
# address is followed by one or more spaces.
BODIES = {
    # Link state, speed and duplex, port-channel membership.
    "ETHPORT-IF_UP": rf"Interface {IF} is up(?: in (?:Layer3|Layer2|mode [a-z]{{1,16}}))?",
    "ETHPORT-IF_ADMIN_UP": rf"Interface {IF} is admin up ?\.?",
    **{"ETHPORT-IF_DOWN_" + reason: _DOWN for reason in _IF_DOWN},
    "ETHPORT-SPEED": rf"Interface {IF}, operational speed changed to [0-9.]{{1,6}} [GMK]bps",
    "ETHPORT-IF_DUPLEX": rf"Interface {IF}, operational duplex mode changed to (?:Full|Half|Auto)",
    "ETHPORT-IF_RX_FLOW_CONTROL": rf"Interface {IF}, operational Receive Flow Control state changed to (?:on|off)",
    "ETHPORT-IF_TX_FLOW_CONTROL": rf"Interface {IF}, operational Transmit Flow Control state changed to (?:on|off)",
    "ETH_PORT_CHANNEL-PORT_UP": rf"{IF}: {IF} is up",
    "ETH_PORT_CHANNEL-PORT_DOWN": rf"{IF}: {IF} is down",
    "ETH_PORT_CHANNEL-PORT_SUSPENDED": rf"{IF}: {IF} is suspended",
    # Routing adjacencies: BGP, OSPFv2/v3, IS-IS.
    "BGP-ADJCHANGE": rf"{_PROCESS} neighbor {ADDRESS} +(?:Up|Down)(?: {REASON})?",
    "OSPF-ADJCHANGE": rf"{_PROCESS} Nbr {IPV4} +on {IF} went [A-Z0-9_]{{1,16}}(?: {REASON})?",
    "OSPFV3-ADJCHANGE": rf"{_PROCESS} Nbr {IPV4} +on {IF} went [A-Z0-9_]{{1,16}}(?: {REASON})?",
    "ISIS-ADJCHANGE": (rf"{_PROCESS} (?:LAN|P2P) adj L[12] [A-Za-z0-9_.-]{{1,64}} over {IF} - "
                       rf"(?:UP|DOWN|INIT)(?: {REASON})?"),
    # Duplicate router id.
    "OSPF-DUPRID": rf"{_PROCESS} Router {IPV4} +on interface {IF} is using our routerid, packet dropped",
    # Spanning tree topology and port roles.
    "STP-PORT_STATE": rf"Port {IF} instance {NAME} moving from [a-z]{{1,16}} to [a-z]{{1,16}}",
    "STP-PORT_ROLE": rf"Port {IF} instance {NAME} role changed to [a-z]{{1,16}}",
    "STP-BLOCK_BPDUGUARD": rf"Received BPDU on port {IF} with BPDU Guard enabled\. Disabling port\.",
    "STP-ROOTGUARD_BLOCK": rf"Root guard blocking port {IF} on {NAME}\.",
    "STP-ROOTGUARD_UNBLOCK": rf"Root guard unblocking port {IF} on {NAME}\.",
    "STP-LOOPGUARD_BLOCK": rf"Loop guard blocking port {IF} on {NAME}\.",
    "STP-LOOPGUARD_UNBLOCK": rf"Loop guard unblocking port {IF} on {NAME}\.",
    # vPC peer and role state.
    "VPC-PEER_KEEP_ALIVE_RECV_FAIL": rf"In domain {NUMBER}, [Vv]PC peer keep-alive receive has failed",
    "VPC-PEER_KEEP_ALIVE_SEND_FAIL": rf"In domain {NUMBER}, [Vv]PC peer keep-alive send has failed",
    "VPC-PEER_KEEP_ALIVE_RECV_SUCCESS": rf"In domain {NUMBER}, [Vv]PC peer keep-alive receive is successful",
    "VPC-ROLE_CHANGE": rf"In domain {NUMBER}, [Vv]PC role status has changed to [A-Za-z ()-]{{1,40}}",
    "VPC-VPC_SUSP_ALL_VPC": r"Peer-link going down, suspending all [Vv]PCs on secondary\.?",
    # Port security and err-disable recovery.
    "ETH_PORT_SEC-ETH_PORT_SEC_SECURITY_VIOLATION_MAX_MAC_VLAN": (
        rf"Port {IF} moved to [A-Z_]{{1,32}} state as host {MAC} is trying to access the port in vlan {NUMBER}"),
    "ETHPORT-IF_ERRDIS_RECOVERY": (rf"Interface {IF} is being recovered from error disabled state "
                                   r"\(Last Reason:[A-Za-z0-9 _-]{1,40}\)"),
}

GRAMMAR = LogGrammar("log-cisco-nxos", PLATFORMS, HEADER, BODIES, body_suffix=r"[ ]*")
