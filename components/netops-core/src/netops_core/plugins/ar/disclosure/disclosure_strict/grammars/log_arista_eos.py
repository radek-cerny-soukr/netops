"""Arista EOS log buffer (``show logging N``, ``show logging last ...``, ``show logging time-range ...``) in the
strict view.

Record: ``<Mon dd hh:mm:ss> <host> <process>: [<context>: ][<seq>: ]%FACILITY-SEVERITY-MNEMONIC: <body>`` (EOS
User Manual, System Event Logging: "timestamp hostname process: [seq number:] %FACILITY-Severity-Mnemonic:
Message text"); a high-resolution time stamp is ISO 8601.  A record of a process that logs without a tag (sshd,
PAM) keeps the time stamp, host and process; its body is never listed.
"""

from __future__ import annotations

from netops_core.disclosure_strict.grammars.log_common import (
    ADDRESS, CLOCK, HOST, IF, IPV4, MAC, MONTH, NAME, NUMBER, TAG, ISO_STAMP, LogGrammar,
)

PLATFORMS = ("arista_eos",)

_STAMP = rf"(?:{MONTH} +[0-9]{{1,2}}(?: [0-9]{{4}})? {CLOCK}|{ISO_STAMP})"
_PROCESS = r"[A-Za-z][A-Za-z0-9_.-]{0,63}(?:\[[0-9]{1,10}\])?"
HEADER = (rf"{_STAMP} +{HOST} +{_PROCESS}: +(?:(?:[A-Z][A-Za-z]{{0,15}} [0-9]{{1,10}}: +)?(?:[0-9]{{1,10}}: +)?"
          rf"{TAG} *)?(?P<body>.*)")

_STATE = r"[A-Za-z]{1,16}"

# Network states whose body stays visible.  The facilities and texts follow the EOS 4.36 system messages as
# captured on cEOS 4.36.1F (Helper fixtures: LINEPROTO, LAG, SPANTREE, OSPF) and the BGP adjacency message quoted in
# Arista Security Advisory 0207 (https://www.arista.com/en/support/advisories-notices/security-advisory/
# 25029-security-advisory-0207).  EOS appends "(message repeated N times in S secs)" to a repeated message.
BODIES = {
    # Line protocol and port-channel membership.
    "LINEPROTO-UPDOWN": rf"Line protocol on Interface {IF}(?: \(VRF {NAME}\))?, changed state to (?:up|down|lowerlayerdown|dormant|notpresent)",
    "LAG-MEMBER_ADDED": rf"Interface {IF} has joined {IF}",
    "LAG-MEMBER_REMOVED": rf"Interface {IF} has left {IF}",
    # Routing adjacencies: BGP and OSPF.
    "BGP-ADJCHANGE": (rf"peer {ADDRESS} \(VRF {NAME}(?: AS [0-9.]{{1,11}})?\) old state:? {_STATE} event:? {_STATE}"
                      rf" new state:? {_STATE}"),
    "OSPF-OSPF_ADJACENCY_ESTABLISHED": rf"NGB {IPV4}, interface {IPV4} +adjacency established",
    "OSPF-OSPF_ADJACENCY_TEARDOWN": rf"NGB {IPV4}, interface {IPV4} +adjacency dropped(?:: [A-Za-z0-9 ,._()-]{{1,80}})?",
    # Spanning tree topology and port roles.
    "SPANTREE-INTERFACE_STATE": rf"Interface {IF} instance {NAME} moving from [a-z]{{1,16}} to [a-z]{{1,16}}",
    "SPANTREE-ROOTCHANGE": (rf"Root changed for instance {NAME}: new root interface is (?:{IF}|\(none\)), "
                            rf"new root bridge mac address is {MAC}(?: \(this switch\))?"),
    "SPANTREE-STABLE_CHANGE": r"Stp state is now (?:stable|not stable)",
    "SPANTREE-INTERFACE_ADD": rf"Interface {IF} has been added to instance {NAME}",
    "SPANTREE-INTERFACE_DEL": rf"Interface {IF} has been removed from instance {NAME}",
    "SPANTREE-MSTP_REGION_BORDER_DETECTED": rf"MSTP region border detected on {IF}",
}

GRAMMAR = LogGrammar("log-arista-eos", PLATFORMS, HEADER, BODIES,
                     body_suffix=rf"(?: \(message repeated {NUMBER} times? in [0-9.]{{1,12}} secs?\))?[ ]*")
