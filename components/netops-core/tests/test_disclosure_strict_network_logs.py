"""Strict log projections over captured CLI and documented event envelopes."""

import re
from pathlib import Path

import pytest

from netops_core.disclosure_strict import assert_idempotent, assert_subset, project
from netops_core.disclosure_strict.markers import LOG_BODY, OPAQUE_LINE


FIXTURES = Path(__file__).resolve().parents[2] / "netops-helper/tests/fixtures"
REAL = FIXTURES / "real"
JUNOS = REAL / "juniper_junos_els/vjunosswitch_26.2R1.7"


def _project(platform, source):
    result = assert_idempotent(platform, "log", source)
    assert_subset(source, result.text, result, platform=platform)
    assert result.coverage == "log" and result.refused is None and not result.dropped
    return result.text


@pytest.mark.parametrize("capture", ["log_messages.admin.txt", "log_interactive_commands.admin.txt", "log_messages.txt"])
def test_junos_log_capture(capture):
    source = (JUNOS / capture).read_text()
    strict = _project("juniper_junos_els", source)
    # This capture has daemon and audit records. The read-only capture is a permission error.
    expected = []
    for row in source.splitlines():
        parts = re.match(r"\w{3} +\d+ \d\d:\d\d:\d\d +\S+ +(?:fpc\d+ +|\S+: *)(?:[A-Z0-9]+(?:_[A-Z0-9]+)+: *)?", row)
        if parts is None:
            expected.append(OPAQUE_LINE)
        else:
            expected.append(parts[0] + (LOG_BODY if parts.end() < len(row) else ""))
    assert strict.splitlines() == expected


@pytest.mark.parametrize("capture", [*sorted((REAL / "exos").glob("*/log_messages.txt")),
                                     REAL / "exos/switch-health/log-port.out"], ids=lambda p: p.parent.name)
def test_exos_log_capture(capture):
    source = capture.read_text()
    strict = _project("exos", source)
    expected = []
    for row in source.splitlines():
        header = re.match(r"\d+/\d+/\d+ \d\d:\d\d:\d\d\.\d+ <[^>]+> +(?>Msg from Master : +)?", row)
        if header is None:
            expected.append(OPAQUE_LINE)
        elif any(f"<Info:vlan.msgs.portLinkState{state}>" in header[0] for state in ("Up", "Down")):
            expected.append(row)
        else:
            expected.append(header[0] + LOG_BODY)
    assert strict.splitlines() == expected


def test_fortios_ssh_read_log_capture():
    source = (FIXTURES / "fortios_80f_802_wifi_log_display_wireless.txt").read_text()
    strict = _project("fortios", source)
    assert "subtype=\"wireless\"" in strict
    expected = []
    for row in source.splitlines():
        header, separator, _ = row.partition(" logdesc=")
        expected.append(header + " " + LOG_BODY if separator else OPAQUE_LINE)
    assert strict.splitlines() == expected


@pytest.mark.parametrize("platform,header,event", [
    ("juniper_junos", "Nov  9 01:08:42.123 2026  router rpd[42]: %DAEMON-4-RPD_BGP_NEIGHBOR_STATE_CHANGED: ",
     "BGP peer 192.0.2.1 changed state from OpenConfirm to Established"),
    ("juniper_junos_els", "<28>1 2026-11-09T01:08:42.123Z router rpd 42 RPD_ISIS_ADJDOWN ",
     "- IS-IS lost L2 adjacency to router via ge-0/0/1.0"),
    ("juniper_junos_els", "Nov  9 01:08:42 /kernel: KERN_ARP_DUPLICATE_ADDR: ",
     "duplicate IP address 192.0.2.1!"),
    ("juniper_junos_els", "Nov  9 01:08:42 router fpc0 L2ALM_DUPLICATE_IP_ADDR: ",
     "Duplicate IP 192.0.2.1 sent from address 00:00:5e:00:53:01"),
    ("juniper_junos_els", "Nov  9 01:08:42 router l2ald[55]: L2ALD_MAC_LIMIT_EXCEEDED_BLOCK: ",
     "Limit on learned MAC addresses exceeded for ge-0/0/1.0"),
    ("exos", "11/09/2026 01:08:42.12 <Noti:vlan.msgs.portLinkStateDown> Msg from Slot 2 : ", "Port 2:1 link down"),
    ("exos", "11/09/2026 01:08:42.12 <Info:OSPFv3.ProtoMgr.NMNbrFSMStateChg> ", "Neighbor FSM changed state"),
    ("exos", "11/09/2026 01:08:42.12 <Info:STP.State.PortRole> ", "[s0:4] Role Change: Root"),
    ("exos", "11/09/2026 01:08:42.12 <Noti:VSM.RmtMLAGPeerDown> ", "Peer 0: router: Peer is down"),
    ("exos", "11/09/2026 01:08:42.12 <Noti:POE.port_delivering> ", "Port 1 is delivering power"),
    ("fortios", '1: date=2026-11-09 time=01:08:42 logid="0103020300" type="event" subtype="router" level="warning" ',
     'logdesc="BGP neighbor status changed" msg="Peer from OpenConfirm to Established"'),
    ("fortios", '1: date=2026-11-09 time=01:08:42 logid="0100032701" type="event" subtype="system" level="error" ',
     'logdesc="Detected IP conflicts on FGT interfaces." msg="Duplicate IP address 192.0.2.1"'),
])
def test_network_event_and_placeholder(platform, header, event):
    source = header + event + "\r\n" + header + "<REDACTED>" + "\r\n" + "continued non-record content"
    if platform == "fortios":
        source = source.replace(header + "<REDACTED>", header + 'msg="<REDACTED>"')
    assert _project(platform, source) == header + event + "\r\n" + header + LOG_BODY + "\r\n" + OPAQUE_LINE


def test_junos_does_not_allow_a_routing_tag_in_an_unrelated_process():
    header = "Nov  9 01:08:42 router sshd[42]: RPD_BGP_NEIGHBOR_STATE_CHANGED: "
    assert _project("juniper_junos_els", header + "unexpected payload") == header + LOG_BODY


def test_junos_preserves_explicit_priority_without_a_tag():
    header = "Nov  9 01:08:42 router sshd[42]: %AUTH-4: "
    assert _project("juniper_junos_els", header + "Invalid user canary") == header + LOG_BODY


def test_exos_event_requires_an_exact_match():
    header = "11/09/2026 01:08:42.12 <Warn:POE.port_deliveringExtra> "
    assert _project("exos", header + "unexpected payload") == header + LOG_BODY


def test_fortios_projects_interleaved_header_fields_and_ignores_quoted_log_ids():
    prefix = 'date=2026-11-09 time=01:08:42 logid="0100032002" type="event" subtype="system" level="alert" '
    body = r'msg="first \" logid=0103020300 and name=canary"'
    tail = ' devid="FGTEXAMPLE0000001" '
    assert _project("fortios", prefix + body + tail + 'user="canary"') == (
        prefix + LOG_BODY + tail + LOG_BODY
    )


@pytest.mark.parametrize("record,recognized", [
    ('logid="0003020300" type="traffic" subtype="router" level="warning"', True),
    ('logid="0103020300" type="event" subtype="system" level="warning"', True),
    ('logid="0103020300" type="event" subtype="router" level="warning" logid="0100032002"', False),
    ('logid="0103020300" type="event" subtype="router"', False),
])
def test_fortios_requires_a_complete_matching_event_header(record, recognized):
    header = "date=2026-11-09 time=01:08:42 " + record + " "
    assert _project("fortios", header + 'msg="canary"') == (header + LOG_BODY if recognized else OPAQUE_LINE)


def test_log_registration_is_limited_to_its_kind_and_platform():
    for platform in ("fortios", "exos", "juniper_junos_els", "juniper_junos"):
        assert project(platform, "config", "").coverage == "allowlist"
    assert project("fortiadc", "log", "unknown").coverage == "none"
