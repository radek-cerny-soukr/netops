"""The strict log grammars of Cisco IOS/IOS XE, Cisco NX-OS and Arista EOS (kind ``log``).

Real log captures of the Helper read fixtures and the failed-login captures of Core: the header of every record
stays, the body only for the listed network states, every other line becomes the log body marker.
"""

from pathlib import Path
import re

import pytest

from netops_core import failed_login, pseudonym
from netops_core.disclosure_strict import Layer, markers, project, strict_layer
from netops_core.disclosure_strict.grammars import log_common
from netops_core.disclosure_strict.projection import default_layer, split_lines
from netops_core.disclosure_strict.subset import assert_projection, assert_subset
from netops_core.plugins.ar.disclosure.disclosure_strict.grammars import arista_eos, log_arista_eos
from netops_core.plugins.cs.disclosure.disclosure_strict.grammars import (
    cisco_ios, cisco_nxos, log_cisco_ios, log_cisco_nxos,
)

COMPONENTS = Path(__file__).resolve().parents[2]
REAL = COMPONENTS / "netops-helper/tests/fixtures/real"
FAILED_LOGIN = Path(__file__).with_name("fixtures") / "failed-login"
KEY = pseudonym.PseudonymKey(bytes(range(32)), pseudonym.ROOT_FILE_SOURCE)
LOG_BODY = markers.LOG_BODY
GRAMMARS = {"cisco_ios": log_cisco_ios.GRAMMAR, "cisco_xe": log_cisco_ios.GRAMMAR,
            "cisco_nxos": log_cisco_nxos.GRAMMAR, "arista_eos": log_arista_eos.GRAMMAR}

# Log captures of the Helper ``ssh_read`` log queries and the tags whose bodies they show in the strict view.
CAPTURES = {
    "cisco_ios/iosv_15.9.3M12/log_messages.admin.txt": ("cisco_ios", {"LINK-UPDOWN", "LINK-CHANGED", "LINEPROTO-UPDOWN", "OSPF-ADJCHG"}),
    "cisco_ios/iosvl2_15.2.20200924/log_messages.admin.txt": ("cisco_ios", {"LINK-UPDOWN", "LINK-CHANGED", "LINEPROTO-UPDOWN"}),
    "cisco_ios/router-health/iosv-admin-log_history.out": ("cisco_ios", set()),
    "cisco_xe/iolxe_17.18.2/log_messages.admin.txt": ("cisco_xe", set()),
    "cisco_xe/iolxe_17.18.2_xe_health/iol-xe-router-admin-log_messages.out": ("cisco_xe", set()),
    "cisco_xe/iolxe_17.18.2_xe_health/iol-xe-switch-admin-log_messages.out": ("cisco_xe", set()),
    "cisco_nxos/nexus9300v_9.3.12/log_messages.txt": ("cisco_nxos", {
        "ETHPORT-IF_UP", "ETHPORT-IF_ADMIN_UP", "ETHPORT-SPEED", "ETHPORT-IF_DUPLEX", "ETHPORT-IF_RX_FLOW_CONTROL",
        "ETHPORT-IF_TX_FLOW_CONTROL", "ETHPORT-IF_DOWN_CFG_CHANGE", "ETHPORT-IF_DOWN_ADMIN_DOWN",
        "ETHPORT-IF_DOWN_CHANNEL_MEMBERSHIP_UPDATE_IN_PROGRESS", "ETH_PORT_CHANNEL-PORT_SUSPENDED", "OSPF-DUPRID"}),
    "cisco_nxos/nxos_health_9.3.12/log.txt": ("cisco_nxos", set()),
    "arista_eos/ceos_4.36.1F/log_messages.txt": ("arista_eos", {
        "LINEPROTO-UPDOWN", "LAG-MEMBER_ADDED", "SPANTREE-INTERFACE_STATE", "SPANTREE-ROOTCHANGE",
        "SPANTREE-STABLE_CHANGE", "SPANTREE-INTERFACE_ADD", "SPANTREE-INTERFACE_DEL",
        "SPANTREE-MSTP_REGION_BORDER_DETECTED", "OSPF-OSPF_ADJACENCY_ESTABLISHED"}),
}
_ANY_TAG = re.compile(r"%([A-Z][A-Za-z0-9_]*)-[0-7]-([A-Z0-9][A-Z0-9_]*):")


def _masked_record(line: str) -> bool:
    return re.search(r":[ ]+" + re.escape(LOG_BODY) + r"\n?$", line) is not None


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def _lines(text):
    return [body for body, _ in split_lines(text)]


def _tag(grammar, line):
    found = re.compile(grammar.tables["header"]).fullmatch(line)
    if found is None or not found.groupdict().get("facility"):
        return None
    return f"{found['facility']}-{found['mnemonic']}"


def _check(platform, text):
    result = assert_projection(platform, "log", text)
    assert result.refused is None and result.coverage == "log"
    assert result.strict_layer == strict_layer()
    return result


@pytest.mark.parametrize("name", sorted(CAPTURES))
def test_log_captures_keep_the_header_and_only_listed_bodies(name):
    platform, expected = CAPTURES[name]
    grammar = GRAMMARS[platform]
    text = _read(REAL / name)
    result = _check(platform, text)
    shown = set()
    records = 0
    for source, output, item in zip(_lines(text), _lines(result.text), result.provenance):
        tag = _tag(grammar, source)
        if not source.strip():
            assert output == source
        elif re.compile(grammar.tables["header"]).fullmatch(source) is None:
            # Not a record: a summary line, a continuation line or a cut line.
            assert output == LOG_BODY and item.reason == "not-a-log-record"
        elif output == source:
            records += 1
            assert tag in grammar.tables["bodies"] and item.reason == "log-state", source
            shown.add(tag)
        else:
            records += 1
            header = source[:len(output) - len(LOG_BODY)]
            assert output == header + LOG_BODY and item.kind == "values"
            assert not grammar.visible_body(tag or "", source[len(header):]) or markers.contains_placeholder(source)
            assert _ANY_TAG.search(header) or platform == "arista_eos"
    assert records and shown == expected


def test_ios_record_parts_and_non_records():
    text = _read(REAL / "cisco_ios/iosv_15.9.3M12/log_messages.admin.txt")
    view = dict(zip(_lines(text), _lines(_check("cisco_ios", text).text)))
    link = "*Nov  8 22:12:23.549: %LINK-3-UPDOWN: Interface GigabitEthernet0/0, changed state to up"
    assert view[link] == link
    ospf = ("*Nov  8 22:58:42.273: %OSPF-5-ADJCHG: Process 29, Nbr 203.0.113.133 on GigabitEthernet0/1.10 from 2WAY to "
            "DOWN, Neighbor Down: Dead timer expired")
    assert view[ospf] == ospf
    config = "*Nov  8 23:02:53.219: %SYS-5-CONFIG_I: Configured from console by netops-admin on vty0 (198.51.100.36)"
    assert view[config] == "*Nov  8 23:02:53.219: %SYS-5-CONFIG_I: " + LOG_BODY
    for line in ("Syslog logging: enabled (0 messages dropped, 3 messages rate-limited, 0 flushes, 0 overruns, "
                 "xml disabled, filtering disabled)", "Log Buffer (8192 bytes):",
                 "Cisco IOS Software, IOSv Software (VIOS-ADVENTERPRISEK9-M), Version 15.9(3)M12, RELEASE SOFTWARE (fc1)"):
        assert view[line] == LOG_BODY
    redacted = "*Nov 19 23:11:50.982: %LINK-2-INTVULN: <REDACTED>"
    assert _check("cisco_ios", redacted + "\n").text == "*Nov 19 23:11:50.982: %LINK-2-INTVULN: " + LOG_BODY + "\n"


def test_nxos_and_eos_record_parts():
    nxos = _read(REAL / "cisco_nxos/nexus9300v_9.3.12/log_messages.txt")
    view = dict(zip(_lines(nxos), _lines(_check("cisco_nxos", nxos).text)))
    duprid = ("2026 Nov  8 23:00:10 host01 %OSPF-4-DUPRID:  ospf-29 [6025] (default) Router 192.0.2.5  on interface "
              "Vlan10 is using our routerid, packet dropped")
    assert view[duprid] == duprid
    neighbor = "2026 Nov  8 22:48:32 host01 %OSPF-4-NEIGH_ERR:  ospf-29 [6025] (default) Neighbor 192.0.2.3  not found, packet dropped"
    assert view[neighbor] == "2026 Nov  8 22:48:32 host01 %OSPF-4-NEIGH_ERR:  " + LOG_BODY
    eos = _read(REAL / "arista_eos/ceos_4.36.1F/log_messages.txt")
    view = dict(zip(_lines(eos), _lines(_check("arista_eos", eos).text)))
    adjacency = ("Nov  8 22:12:52 host04 Ospf: Instance 29: %OSPF-4-OSPF_ADJACENCY_ESTABLISHED: NGB 203.0.113.135, "
                 "interface 192.0.2.3  adjacency established")
    assert view[adjacency] == adjacency
    lldp = ('Nov  8 22:22:52 host04 Lldp: %LLDP-5-NEIGHBOR_TIMEOUT: LLDP neighbor with chassisId 0000.5e00.5316 and '
            'portId "Ethernet1/1" timed out on interface Ethernet3')
    assert view[lldp] == "Nov  8 22:22:52 host04 Lldp: %LLDP-5-NEIGHBOR_TIMEOUT: " + LOG_BODY
    repeated = [line for line in view if "(message repeated" in line and "%ETH-4-" in line][0]
    assert _masked_record(view[repeated])


# Documented message texts of the listed states (system message guides cited in the grammar modules).
DOCUMENTED = {
    "cisco_ios": (
        "*Mar  1 00:01:02.123: %BGP-5-ADJCHANGE: neighbor 192.0.2.2 Up",
        "*Mar  1 00:01:02.123: %BGP-5-ADJCHANGE: neighbor 192.0.2.2 vpn vrf BLUE Down BGP Notification sent",
        "Mar  1 2026 00:01:02.123 UTC: %BGP_SESSION-5-ADJCHANGE: neighbor 2001:db8::2 IPv6 Unicast topology base removed from session  Peer closed the session",
        "000123: *Mar  1 00:01:02: %OSPFv3-5-ADJCHG: Process 1, IPv6, Nbr 192.0.2.9 on GigabitEthernet1 from LOADING to FULL, Loading Done",
        "*Mar  1 00:01:02.123: %CLNS-5-ADJCHANGE: ISIS: Adjacency to R2 (GigabitEthernet0/1) Up, new adjacency",
        "*Mar  1 00:01:02.123: %SPANTREE-5-ROOTCHANGE: Root Changed for vlan 10: New Root Port is GigabitEthernet1/0/1. New Root Mac Address is 0011.2233.4455",
        "*Mar  1 00:01:02.123: %SPANTREE-6-PORT_STATE: Port Gi1/0/1 instance 10 moving from learning to forwarding",
        "*Mar  1 00:01:02.123: %SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port GigabitEthernet1/0/2 with BPDU Guard enabled. Disabling port.",
        "*Mar  1 00:01:02.123: %PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/2, putting Gi1/0/2 in err-disable state",
        "*Mar  1 00:01:02.123: %PM-4-ERR_RECOVER: Attempting to recover from bpduguard err-disable state on Gi1/0/2",
        "*Mar  1 00:01:02.123: %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 0011.2233.4455 on port GigabitEthernet1/0/3.",
        "*Mar  1 00:01:02.123: %IP-4-DUPADDR: Duplicate address 192.0.2.1 on Vlan10, sourced by 0011.2233.4455",
        "*Mar  1 00:01:02.123: %IPV6_ND-4-DUPLICATE: Duplicate address 2001:DB8::1 on Vlan10",
        "*Mar  1 00:01:02.123: %ILPOWER-7-DETECT: Interface Gi1/0/4: Power Device detected: IEEE PD",
        "*Mar  1 00:01:02.123: %ILPOWER-5-POWER_GRANTED: Interface Gi1/0/4: Power granted",
        "1d02h: %LINEPROTO-5-UPDOWN: Line protocol on Interface Vlan10, changed state to down",
    ),
    "cisco_nxos": (
        "2026 Nov  8 22:18:42 leaf1 %BGP-5-ADJCHANGE:  bgp-65001 [8711] (default) neighbor 192.0.2.2 Up",
        "2026 Nov  8 22:18:42 leaf1 %OSPF-5-ADJCHANGE:  ospf-1 [5023] Nbr 192.0.2.2 on Ethernet1/1 went DOWN",
        "2026 Nov  8 22:18:42 leaf1 %ISIS-5-ADJCHANGE:  isis-1 [12345] LAN adj L2 leaf2 over Ethernet1/2 - UP on MT-0",
        "2026 Nov  8 22:18:42 leaf1 %STP-6-PORT_STATE: Port Ethernet1/3 instance VLAN0010 moving from learning to forwarding",
        "2026 Nov  8 22:18:42 leaf1 %STP-2-BLOCK_BPDUGUARD: Received BPDU on port Ethernet1/3 with BPDU Guard enabled. Disabling port.",
        "2026 Nov  8 22:18:42 leaf1 %ETHPORT-2-IF_DOWN_ERROR_DISABLED: Interface Ethernet1/3 is down (Error disabled. Reason:BPDUGuard)",
        "2026 Nov  8 22:18:42 leaf1 %VPC-2-PEER_KEEP_ALIVE_RECV_FAIL: In domain 400, VPC peer keep-alive receive has failed",
        "2026 Nov  8 22:18:42 leaf1 %VPC-5-PEER_KEEP_ALIVE_RECV_SUCCESS: In domain 400, vPC peer keep-alive receive is successful",
        "2026 Nov  8 22:18:42 leaf1 %ETH_PORT_CHANNEL-5-PORT_UP: port-channel10: Ethernet1/5 is up",
    ),
    "arista_eos": (
        "Nov  8 22:12:52 leaf1 Bgp: %BGP-5-ADJCHANGE: peer 192.0.2.2 (VRF default) old state: Established event: "
        "SentNotification new state: Idle",
        "Nov  8 22:12:52 leaf1 Lag: %LAG-5-MEMBER_REMOVED: Interface Ethernet6 has left Port-Channel1",
        "2026-11-08T22:12:52.123456+01:00 leaf1 Ebra: %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1, "
        "changed state to down",
    ),
}


@pytest.mark.parametrize("platform", sorted(DOCUMENTED))
def test_documented_network_states_stay_visible_and_other_text_is_masked(platform):
    lines = DOCUMENTED[platform]
    text = "".join(line + "\n" for line in lines)
    assert _check(platform, text).text == text
    for line in lines:
        changed = line + ' key="hunter2"'
        out = _check(platform, changed + "\n").text
        assert "hunter2" not in out and _masked_record(out) and out.startswith(line[:10])


@pytest.mark.parametrize("platform", sorted(GRAMMARS))
def test_placeholders_unrecognized_lines_and_stored_views(platform):
    sample = DOCUMENTED.get(platform, DOCUMENTED["cisco_ios"])[0]
    masked_value = sample.rsplit(" ", 1)[0] + " <REDACTED>"
    out = _lines(_check(platform, masked_value + "\n" + "<REDACTED>\nrandom text 1\n\n").text)
    assert _masked_record(out[0]) and "<REDACTED>" not in out[0]
    assert out[1:] == ["<REDACTED>", LOG_BODY, ""]
    once = _check(platform, sample + "\n" + masked_value + "\nrandom text\n")
    twice = project(platform, "log", once.text)
    assert twice.text == once.text and all(item.kind in ("same", "marker") for item in twice.provenance)


FAILED = {
    "cisco_ios": "cisco_ios/show-logging-login.txt",
    "cisco_xe": "cisco_xe/cisco_xe_login.txt",
    "cisco_nxos": "cisco_nxos/nxos-login-excerpt.log",
    "arista_eos": "arista_eos/var-log-secure.txt",
}
NAMES = ("netops-nouser-1019", "netops-nouser-1", "netops-check")


@pytest.mark.parametrize("platform", sorted(FAILED))
def test_failed_login_names_appear_in_no_form(platform):
    raw = _read(FAILED_LOGIN / FAILED[platform])
    standard = failed_login.pseudonymize_failed_logins(raw, platform, pseudonym=KEY.user).text
    pseudonyms = [KEY.user(name) for name in NAMES]
    assert any(item in standard for item in pseudonyms), "the standard view carries a pseudonym"
    result = _check(platform, standard)
    folded = result.text.casefold()
    for form in (*NAMES, *pseudonyms):
        assert form.casefold() not in folded
    for source, output in zip(_lines(standard), _lines(result.text)):
        if source.strip():
            assert output.endswith(LOG_BODY) and source.startswith(output[:-len(LOG_BODY)])
            assert output != LOG_BODY, "every captured line is a record with a header"


def test_registry_has_a_log_grammar_next_to_the_configuration_grammar():
    layer = default_layer()
    for platform, grammar in GRAMMARS.items():
        assert layer.grammar(platform, "log") is grammar
    assert layer.grammars["cisco_ios"] is cisco_ios.GRAMMAR and layer.grammar("cisco_xe", "config") is cisco_ios.GRAMMAR
    assert layer.grammars["cisco_nxos"] is cisco_nxos.GRAMMAR and layer.grammars["arista_eos"] is arista_eos.GRAMMAR
    assert project("cisco_ios", "interfaces", "x\n").coverage == "none"
    with pytest.raises(ValueError, match="two grammars"):
        Layer((log_cisco_ios.GRAMMAR, log_common.LogGrammar("other", ("cisco_xe",), r"(?P<body>.*)", {})))
    changed = log_common.LogGrammar("log-cisco-ios", log_cisco_ios.PLATFORMS, log_cisco_ios.HEADER,
                                    {**log_cisco_ios.BODIES, "SYS-CONFIG_I": ".*"}, r"[ ]*")
    assert Layer((changed,)).strict_layer != Layer((log_cisco_ios.GRAMMAR,)).strict_layer


def test_a_failing_log_grammar_refuses_with_markers():
    class Broken(log_common.LogGrammar):
        def decide(self, lines, kind, meta):
            raise RuntimeError("broken")

    layer = Layer((Broken("broken", ("cisco_ios",), r"(?P<body>.*)", {}),))
    text = "*Mar  1 00:01:02.123: %LINK-3-UPDOWN: Interface Gi0/1, changed state to up\n"
    result = layer.project("cisco_ios", "log", text)
    assert result.refused == "grammar-error" and result.coverage == "log" and "Gi0/1" not in result.text
    assert_subset(text, result.text, result, platform="cisco_ios")
