from __future__ import annotations

import copy
import json
import re

import pytest
from conftest import request_bytes

from netops_admin import plugin_host, profiles
from netops_core.plugins.ft.plan import fortios_tables
from netops_admin.errors import Rejected
from netops_admin.request import MAX_REQUEST_BYTES, parse_request
from netops_admin.state import Store

cisco_routing = plugin_host.cisco_layer("plan.cisco_routing")


def test_valid_request_parses():
    request = parse_request(request_bytes(device="fw-1"))
    assert request.op == "create"
    assert request.device == "fw-1"
    assert len(request.fingerprint()) == 64


@pytest.mark.parametrize(("raw", "fragment"), [
    (b"\xff", "UTF-8 JSON"),
    (b"[]", "JSON object"),
    (b"x" * (MAX_REQUEST_BYTES + 1), "larger than"),
])
def test_malformed_requests(raw, fragment):
    with pytest.raises(Rejected) as caught:
        parse_request(raw)
    assert fragment in caught.value.reasons[0]


@pytest.mark.parametrize(("fields", "fragment"), [
    ({"extra": 1}, "unknown ['extra']"),
    ({"op": "replace"}, "op must be one of"),
    ({"op": "run"}, "op must be one of"),
    ({"request_id": "short"}, "request_id"),
    ({"request_id": "has space in it"}, "request_id"),
    ({"reason": " "}, "reason must be"),
    ({"reason": "r" * 501}, "longer than 500"),
    ({"user_request": "u" * 4001}, "longer than 4000"),
    ({"changes": []}, "changes must be an object"),
    ({"changes": {"Bad_Name": "x"}}, "not a CLI attribute name"),
    ({"changes": {"comment": {"invalid": "a"}}}, "string, an integer or null"),
    ({"changes": {"comment": 1.5}}, "string, an integer or null"),
    ({"changes": {"a%d" % index: "x" for index in range(17)}}, "more than 16"),
    ({"device": "has space"}, "inventory alias"),
    ({"key": ""}, "key must be"),
])
def test_invalid_requests(fields, fragment):
    with pytest.raises(Rejected) as caught:
        parse_request(request_bytes(**fields))
    assert fragment in caught.value.reasons[0]


def test_missing_field_is_refused():
    body = json.loads(request_bytes())
    del body["user_request"]
    with pytest.raises(Rejected) as caught:
        parse_request(json.dumps(body).encode())
    assert "missing ['user_request']" in caught.value.reasons[0]


CISCO_CONTEXT_OPERATIONS = {
    "vrf": "create update delete",
    "vrf-interface": "update",
    "acl-network-object": "create update delete",
    "acl-service-object": "create update delete",
}
CISCO_EDGE_OPERATIONS = {
    "nat-interface": "update",
    "nat-pat": "create delete",
    "ipsec-tunnel": "create delete",
    "ipsec-tunnel-route": "create delete",
}
NXOS_OVERLAY_OPERATIONS = {
    "vxlan-vlan-vni": "update",
    "vxlan-nve-member": "create delete",
    "vxlan-vrf-member": "create delete",
    "evpn-neighbor": "create update delete",
    "evpn-address-family": "create delete",
}

CISCO_FORWARDING_OPERATIONS = {
    "bfd-ospf": "create delete",
    "bfd-timers": "create update delete",
    "igmp-snooping": "create update delete",
    "qos-interface": "create update delete",
    "qos-policy": "create update delete",
    "span-session": "create",
    "static-arp": "create update delete",
    "static-mac": "create delete",
}
NXOS_QUEUE_OPERATIONS = {
    "qos-queue-interface": "create update delete",
    "qos-queue-policy": "create update delete",
}

CISCO_ROUTING_OPERATIONS = {
    "ospf-process": "create update delete", "ospf-interface": "create update delete",
    "eigrp-process": "create update delete", "eigrp-interface": "create update delete",
    "bgp-neighbor": "create update delete", "bgp-network": "create delete",
    "ip-prefix-list": "create update delete", "route-map": "create update delete",
    "policy-route-interface": "create update delete", "hsrp": "create update delete",
    "vrrp": "create update delete", "interface-track": "create delete",
}
CISCO_IOS_TRACKING_OPERATIONS = {
    "ip-sla": "create delete", "ip-sla-track": "create delete", "tracked-static-route": "create update delete",
}


def test_shipped_profiles_load():
    loaded = profiles.load_profiles()
    base = {("fortios", "firewall address"), ("exos", "vlan"), ("exos", "ports"),
                           ("exos", "bootprelay"), ("exos", "dhcp-server"),
                           ("exos", "ospf"), ("exos", "ospf-area"), ("exos", "ospf-interface"),
                           ("exos", "bgp"), ("exos", "bgp-neighbor"),
                           ("fortios", "firewall addrgrp"), ("fortios", "system dhcp server/reserved-address"),
                           ("fortios", "system dns-database/dns-entry"),
                           ("fortios", "vpn ipsec phase2-interface"),
                           ("exos", "vlan-membership"), ("fortios", "firewall policy"),
                           ("fortios", "firewall service custom"), ("fortios", "firewall vip"),
                           ("fortios", "firewall ippool"), ("exos", "inline-power"), ("exos", "port-bounce"),
                           ("exos", "poe-cycle"),
                           ("eos", "interface"), ("eos", "vlan-membership"), ("eos", "vlan"),
                           ("eos", "port-bounce"), ("eos", "inline-power"),
                           ("eos", "static-route"), ("eos", "l3-interface"), ("eos", "ip-routing"),
                           ("eos", "vrrp"), ("eos", "varp"), ("eos", "varp-mac"),
                           ("eos", "ip-access-list"), ("eos", "interface-access-group"),
                           ("eos", "port-channel"), ("eos", "port-channel-member"), ("eos", "mlag-port"),
                           ("eos", "mlag-peer"), ("eos", "stp-port"), ("eos", "stp-vlan"),
                           ("eos", "ntp-server"), ("eos", "syslog-host"), ("eos", "dns-server"),
                           ("eos", "system-services"), ("eos", "startup-config"),
                           ("ruckus", "wlan"), ("ruckus", "dhcp-relay"),
                           ("eos", "ospf-process"), ("eos", "ospf-network"), ("eos", "ospf-interface"),
                           ("eos", "ip-prefix-list"), ("eos", "route-map"), ("eos", "bgp-neighbor"),
                           ("eos", "dhcp-pool"), ("eos", "dhcp-relay"),
                           ("eos", "snmp-host"), ("eos", "snmp-traps"), ("eos", "monitor-session"),
                           ("eos", "storm-control"), ("eos", "port-qos"), ("eos", "poe-port"),
                           ("eos", "dhcp-snooping"), ("eos", "vrf"), ("eos", "uplink-port"),
                           ("ios", "interface"), ("ios", "vlan-membership"), ("ios", "vlan"),
                           ("ios", "static-route"), ("ios", "l3-interface"), ("ios", "etherchannel-member"),
                           ("ios", "port-bounce"), ("ios", "poe-cycle"), ("ios", "inline-power"),
                           ("iosxe", "port-bounce"), ("iosxe", "poe-cycle"), ("iosxe", "inline-power"),
                           ("ios", "ip-access-list"), ("ios", "interface-access-group"),
                           ("ios", "dhcp-pool"), ("ios", "dhcp-reservation"),
                           ("ios", "dhcp-exclusion"), ("ios", "dhcp-relay"),
                           ("ios", "ntp-server"), ("ios", "syslog-host"), ("ios", "static-host"),
                           ("ios", "system-services"), ("ios", "startup-config"),
                           ("iosxe", "interface"), ("iosxe", "vlan-membership"), ("iosxe", "vlan"),
                           ("iosxe", "static-route"), ("iosxe", "l3-interface"), ("iosxe", "etherchannel-member"),
                           ("iosxe", "ip-access-list"), ("iosxe", "interface-access-group"),
                           ("iosxe", "dhcp-pool"), ("iosxe", "dhcp-reservation"),
                           ("iosxe", "dhcp-exclusion"), ("iosxe", "dhcp-relay"),
                           ("iosxe", "ntp-server"), ("iosxe", "syslog-host"), ("iosxe", "static-host"),
                           ("iosxe", "system-services"), ("iosxe", "startup-config"),
                           ("exos", "iproute"), ("exos", "vrrp"),
                           ("exos", "acl-policy"), ("exos", "acl-attachment"),
                           ("exos", "ntp-server"), ("exos", "ntp"), ("exos", "sntp-server"),
                           ("exos", "syslog-target"), ("exos", "dns-server"), ("exos", "dns-suffix"),
                           ("exos", "system-name"),
                           ("exos", "port-link"), ("exos", "jumbo-frame-size"), ("exos", "sharing"),
                           ("exos", "stpd"), ("exos", "stpd-port"), ("exos", "stpd-vlan-port"), ("exos", "elrp"),
                           ("exos", "mlag-peer"), ("exos", "mlag-port"),
                           ("exos", "inline-power-port"), ("exos", "mirror"), ("exos", "port-flood-limit"),
                           ("exos", "vlan-tag"), ("exos", "virtual-router"), ("exos", "vr-vlan"),
                           ("exos", "dhcp-snooping"), ("exos", "dhcp-trusted-port"),
                           ("exos", "account"), ("exos", "radius-server"), ("exos", "tacacs-server"),
                           ("exos", "snmpv3-user"), ("exos", "snmpv3-group"), ("exos", "snmpv3-target"),
                           ("exos", "netlogin-mac"), ("exos", "netlogin-port"), ("exos", "lldp-voice"),
                           ("fortiadc", "load-balance pool/pool_member"),
                           ("fortiadc", "system certificate local_cert_group/group_member"),
                           ("fortiadc", "load-balance virtual-server"), ("fortiadc", "load-balance real-server"),
                           ("fortiadc", "system health-check"), ("fortiadc", "load-balance pool"),
                           ("fortiadc", "load-balance virtual-server/rollout"), ("fortiadc", "system interface"),
                           ("fortiadc", "system dns"), ("fortiadc", "system time ntp"),
                           ("fortiadc", "log setting global_remote"), ("fortiadc", "router static"),
                           ("fortiadc", "system snmp user"),
                           ("fortiadc", "system snmp user/lifecycle"),
                           ("nxos", "interface"), ("nxos", "vlan-membership"), ("nxos", "vlan"),
                           ("nxos", "static-route"), ("nxos", "l3-interface"), ("nxos", "dhcp-relay"),
                           ("nxos", "port-bounce"), ("nxos", "port-channel"), ("nxos", "port-channel-member"),
                           ("nxos", "vpc-port"), ("nxos", "vpc-peer-link"), ("nxos", "vpc-domain"),
                           ("nxos", "ip-access-list"), ("nxos", "interface-access-group"),
                           ("nxos", "ntp-server"), ("nxos", "ntp-source"), ("nxos", "syslog-server"),
                           ("nxos", "syslog-source"), ("nxos", "dns-server"), ("nxos", "dns-domain"),
                           ("nxos", "startup-config"),
                           ("junos", "interface"), ("junos", "vlan-membership"), ("junos", "vlan"),
                           ("junos", "system"), ("junos", "ntp-server"), ("junos", "syslog-host"),
                           ("junos", "static-route"), ("junos", "irb"), ("junos", "vrrp"),
                           ("junos", "poe"), ("junos", "inline-power"), ("junos", "port-bounce"),
                           ("junos", "lag"), ("junos", "rstp"), ("junos", "rstp-interface"),
                           ("junos", "ospf-interface"), ("junos", "ospf3-interface"), ("junos", "prefix-list"),
                           ("junos", "route-policy"), ("junos", "bgp-group"), ("junos", "bgp-neighbor"),
                           ("junos", "firewall-filter"), ("junos", "filter-binding"),
                           ("junos", "security-zone"), ("junos", "address-book-address"),
                           ("junos", "address-book-set"), ("junos", "security-policy"),
                           ("junos", "nat-source-rule"), ("junos", "nat-destination-pool"),
                           ("junos", "nat-destination-rule"),
                           ("junos", "dhcp-pool"), ("junos", "dhcp-reservation"), ("junos", "dhcp-relay-server"),
                           ("junos", "dhcp-relay-group"), ("junos", "ipsec-vpn"),
                           ("junos", "login-user"), ("junos", "radius-server"), ("junos", "tacplus-server"),
                           ("junos", "authentication-order"), ("junos", "radius-target"), ("junos", "tacplus-target"),
                           ("junos", "snmp-v3-user-group"), ("junos", "snmp-v3-access"), ("junos", "snmp-v3-target"),
                           ("junos", "poe-settings"), ("junos", "analyzer"), ("junos", "storm-control-profile"),
                           ("junos", "storm-control-port"), ("junos", "port-qos"), ("junos", "dot1x-port"),
                           ("junos", "dhcp-security-group"), ("junos", "uplink-admin-state"), ("junos", "routing-instance"),
                           ("fortios", "system interface"), ("fortios", "router static"),
                           ("fortios", "switch-controller managed-switch/ports"), ("fortios", "port-bounce"),
                           ("fortios", "poe-cycle")}
    # the groups of wave A add only the planned FortiOS tables of the registry; integration of wave A
    # turns the subset into equality
    base |= cisco_routing.profile_keys()
    cisco = {(platform, table) for platform in ("ios", "iosxe", "nxos") for table in (
        "link-profile", "routed-link-profile", "l2-guard", "stp-vlan-priority", "port-discovery",
        "l2-trust", "l2-vlan-security")}
    cisco |= {(platform, table) for platform in ("ios", "iosxe", "nxos")
              for table in ("management-vty", "management-ssh", "snmpv3-host", "snmpv3-user", "local-account")}
    cisco |= {(platform, table) for platform in ("ios", "iosxe")
              for table in ("port-authentication", "snmpv3-group")}
    cisco |= {("nxos", "management-role"), ("nxos", "management-aaa")}
    cisco.add(("iosxe", "snmp-view"))
    base |= cisco
    # The Ruckus Unleashed WLAN tuning, SNMPv2 agent and AAA server profiles
    ruckus_e23 = {("ruckus", "wlan-tuning"), ("ruckus", "snmpv2-agent"), ("ruckus", "aaa-server")}
    base |= ruckus_e23
    eos_management = {("eos", table) for table in (
        "account-ssh-key", "boot-image", "config-restore", "local-account",
        "management-aaa", "management-role", "snmpv3-user",
    )}
    base |= eos_management
    ruckus_management = {("ruckus", "wlan-roaming"), ("ruckus", "snmp-trap"), ("ruckus", "local-user")}
    base |= ruckus_management
    base.add(("fabric_engine", "startup-config"))
    # Linux (1.0.17): the netplan family, timesyncd and rsyslog drop-ins, accounts and inet netops; measured
    # live on Ubuntu 26.04.1, the network tables also with native systemd-networkd on Debian 13.7
    linux = {("linux", table) for table in ("ip-address", "vlan", "static-route", "ntp-server", "syslog-host")}
    linux |= {("linux", table) for table in ("local-user", "ssh-key", "firewall-rule")}
    base |= linux
    assert all(loaded[identity].measured for identity in linux)
    added = set(loaded) - base
    assert base <= set(loaded)
    measured_snmp = {("iosxe", "snmp-view"), ("iosxe", "snmpv3-group")}
    assert all(loaded[identity].measured for identity in measured_snmp)
    tuning = ("ruckus", "wlan-tuning")
    unmeasured = (cisco - measured_snmp) | (ruckus_e23 - {tuning}) | eos_management
    assert all(not loaded[identity].measured for identity in unmeasured)
    for identity in ruckus_management | {tuning}:
        profile = loaded[identity]
        assert profile.measured
        record, = profile.measured_evidence
        assert record.platform == "Ruckus R610 Unleashed"
        assert record.version == "200.15.6.212 build 27"
        assert record.date == ("2026-12-25" if identity == tuning else "2026-12-02")
        assert record.operations == ("apply", "undo")
    assert all(loaded[identity].ops == ("update",) for identity in ruckus_e23)
    zoneflex_tables = {"device-name", "wlan", "wlan-vlan", "radio", "syslog", "snmp", "ntp", "management-access"}
    assert {table for platform, table in added if platform == "ruckus_zoneflex"} == zoneflex_tables
    for table in sorted(zoneflex_tables):
        zoneflex = loaded[("ruckus_zoneflex", table)]
        assert zoneflex.ops == ("update",)
        assert zoneflex.measured
        record, = zoneflex.measured_evidence
        assert (record.platform, record.version, record.operations) == (
            "Ruckus ZoneFlex 7055 Solo", "104.0.0.0.1347", ("apply", "undo"))
    assert {platform for platform, _table in added} <= {"fortios", "fabric_engine", "ruckus_zoneflex"}
    assert {table for platform, table in added if platform == "fortios"} <= fortios_tables.PLANNED_TABLES | {"system admin"}
    assert loaded[("fortiadc", "load-balance pool/pool_member")].versions == ("7.6.7 build0676",)
    assert loaded[("fortiadc", "load-balance pool/pool_member")].exact_versions
    assert loaded[("exos", "ports")].implicit_keys and loaded[("exos", "ports")].ops == ("update",)
    assert loaded[("fortios", "firewall address")].versions == (
        "8.0.0 build0167", "7.6.8 build3744", "7.6.7 build3704", "8.0.2 build0251",
        "7.6.9 build3752", "8.0.3 build0253",
    )
    assert loaded[("fortios", "firewall policy")].versions == ("7.6.8 build3744", "8.0.2 build0251")
    assert loaded[("fortios", "firewall service custom")].versions == ("7.6.8 build3744", "8.0.2 build0251")
    assert not loaded[("fortios", "firewall service custom")].provisional
    assert loaded[("fortios", "firewall service custom")].measured
    assert loaded[("fortios", "firewall addrgrp")].versions == ("8.0.0 build0167", "7.6.8 build3744", "7.6.7 build3704")
    assert loaded[("fortios", "system dhcp server/reserved-address")].versions == ("8.0.0 build0167", "7.6.8 build3744", "7.6.7 build3704")
    assert loaded[("exos", "vlan")].versions == ("33.7.1.6", "33.6.1.14")
    assert loaded[("fortios", "port-bounce")].action == "port-bounce"
    assert loaded[("fortios", "poe-cycle")].action == "poe-cycle"
    assert set(loaded[("fortios", "switch-controller managed-switch/ports")].attributes) == {
        "description", "status", "vlan", "allowed-vlans", "untagged-vlans", "allowed-vlans-all", "poe-status",
    }
    assert loaded[("exos", "inline-power")].action is None
    assert loaded[("exos", "port-bounce")].action == "port-bounce"
    assert set(loaded[("exos", "ports")].attributes) == {"display-string", "description-string", "admin-state"}
    assert loaded[("eos", "interface")].versions == ("4.36.1F",) and loaded[("eos", "interface")].exact_versions
    # Eos port maintenance: speed, MTU and PoE of an EOS port; bounce and PoE cycle have their own tables
    assert set(loaded[("eos", "interface")].attributes) == {"description", "admin-state", "speed", "mtu", "poe"}
    assert loaded[("eos", "port-bounce")].action == "port-bounce"
    assert loaded[("eos", "inline-power")].action == "poe-cycle"
    assert loaded[("eos", "vlan-membership")].ops == ("update",)
    assert set(loaded[("eos", "vlan-membership")].attributes) == {"access-vlan", "mode", "allowed-vlans", "native-vlan",
                                                                  "voice-vlan", "dot1x", "mab"}
    assert loaded[("eos", "vlan")].ops == ("create", "update", "delete") and loaded[("eos", "vlan")].exact_versions
    assert loaded[("nxos", "interface")].versions == ("9.3(12)",) and loaded[("nxos", "interface")].exact_versions
    assert set(loaded[("nxos", "interface")].attributes) == {"description", "admin-state"}
    assert loaded[("nxos", "vlan-membership")].ops == ("update",)
    assert loaded[("ios", "interface")].versions == ("15.9(3)M12", "15.2(20200924:215240)")
    assert loaded[("ios", "vlan-membership")].versions == ("15.2(20200924:215240)",)
    assert loaded[("iosxe", "interface")].versions == ("17.18.2",) == loaded[("iosxe", "vlan-membership")].versions
    assert all(loaded[(platform, table)].exact_versions for platform in ("ios", "iosxe")
               for table in ("interface", "vlan-membership"))
    assert loaded[("junos", "interface")].versions == ("26.2R1.7",) and loaded[("junos", "interface")].exact_versions
    assert loaded[("junos", "interface")].implicit_keys and loaded[("junos", "vlan-membership")].implicit_keys
    assert loaded[("junos", "authentication-order")].ops == ("update",)
    for table in ("radius-target", "tacplus-target"):
        profile = loaded[("junos", table)]
        assert profile.ops == ("create", "delete")
        assert profile.attributes["secret-ref"].writes == "secret"
    assert set(loaded[("junos", "interface")].attributes) == {"description", "admin-state", "speed", "auto-negotiation", "mtu"}
    assert loaded[("junos", "vlan-membership")].attributes["access-vlan"].default == "default"


def shipped():
    path = next(p for name, _, _, p in profiles.profile_sources() if name == "fortios-firewall-address.json")
    return json.loads(path.read_text(encoding="utf-8"))


def test_measured_configuration_profiles_describe_the_return_without_qualification():
    # The live record is measured_evidence (and docs/verified-support.md); rollback_evidence, which the
    # preview returns, describes the return mechanism only.
    live = re.compile(r"\b(?:measured on|measured directly on devices|verified live|live write and return)\b")
    restored = re.compile(r"\b(?:undo|restore\w*|revert\w*|return\w*|rollback|inverse|safeguard)\b")
    measured = {key: profile for key, profile in profiles.load_profiles().items()
                if profile.measured and profile.action not in ("port-bounce", "poe-cycle")}
    assert measured
    missing = [key for key, profile in measured.items()
               if not profile.measured_evidence or not restored.search(profile.rollback_evidence.lower())]
    assert not missing, f"measured profiles without a live record or a described return: {missing}"
    qualified = [key for key, profile in measured.items() if live.search(profile.rollback_evidence.lower())]
    assert not qualified, f"rollback_evidence still states a qualification: {qualified}"


def test_every_shipped_profile_states_measured_explicitly():
    # O10 (A1.4): each profile declares measurement for its current execution path.
    raw = {name: json.loads(entry.read_bytes()) for name, _, _, entry in profiles.profile_sources()}
    assert all(isinstance(data.get("measured"), bool) for data in raw.values())
    # 251 from 1.0.17 plus FortiADC health-check, ZoneFlex ntp and management-access, and Unleashed wlan-tuning.
    assert sum(data["measured"] for data in raw.values()) == 255
    assert all(("measured_evidence" in data) == data["measured"] for data in raw.values())
    loaded = profiles.load_profiles()
    for (platform, table), profile in loaded.items():
        if not profile.measured:
            assert profile.measured_evidence == (), (platform, table)
            continue
        assert profile.measured_evidence, (platform, table)
        versions = {record.profile_version for record in profile.measured_evidence}
        assert versions <= set(profile.versions), (platform, table)
        assert any("apply" in record.operations for record in profile.measured_evidence), (platform, table)
        if profile.action in ("port-bounce", "poe-cycle"):
            assert all(record.operations == ("apply",) for record in profile.measured_evidence), (platform, table)
        # every shipped measurement names its exact day
        assert all(record.date and len(record.date) == 10 for record in profile.measured_evidence), (platform, table)
    vlan = loaded[("exos", "vlan")].measured_evidence
    assert [(record.platform, record.version, record.date, record.operations) for record in vlan] == [
        ("X440-G2", "33.7.1.6-patch1-11", "2026-11-17", ("apply", "undo")),
        ("EXOS-VM", "33.6.1.14", "2026-11-18", ("apply", "undo")),
    ]
    poe_cycle = loaded[("exos", "poe-cycle")].measured_evidence
    assert [(record.platform, record.version, record.date, record.operations) for record in poe_cycle] == [
        ("X440G2-12p-10G4", "33.7.1.6-patch1-11", "2026-11-28", ("apply",)),
    ]
    service = loaded[("fortios", "firewall service custom")].measured_evidence
    assert [(record.platform, record.version, record.date, record.operations) for record in service] == [
        ("FortiGate-60F", "7.6.8 build3744", "2026-11-14", ("apply", "undo", "rollback")),
        ("FortiGate-80F", "8.0.2 build0251", "2026-11-14", ("apply", "undo", "rollback")),
        ("FortiGate-60F", "7.6.8 build3744", "2026-12-01", ("apply", "undo")),
    ]


def test_shipped_evidence_lists_only_the_measured_kind_of_operation():
    loaded = profiles.load_profiles()
    trusthost, = loaded[("fortios", "system admin")].measured_evidence
    assert (trusthost.platform, trusthost.version, trusthost.date, trusthost.operations) == (
        "FortiGate-60F", "7.6.8 build3744", "2026-11-28", ("apply", "undo"))
    address = loaded[("fortios", "firewall address")].measured_evidence
    # 7.6.8: enrollment probe ended reverted; 8.0.2: only the webhook return was measured; 7.6.8 2026-12-02: apply and
    # undo of the subnet change of an address policies use (1.0.16), rollback not exercised
    later = [(record.version, record.operations) for record in address if record.version.startswith(("7.6.8", "8.0.2"))]
    assert later == [("7.6.8 build3744", ("rollback",)), ("8.0.2 build0251", ("rollback",)),
                     ("7.6.8 build3744", ("apply", "undo"))]
    for key in (("eos", "interface"), ("eos", "vlan-membership"), ("junos", "interface"),
                ("junos", "vlan-membership"), ("nxos", "interface"), ("nxos", "vlan-membership")):
        assert all("rollback" not in record.operations for record in loaded[key].measured_evidence), key
    interface = loaded[("iosxe", "interface")].measured_evidence
    assert [record.platform for record in interface] == ["IOL XE", "IOL-L2 XE"]


def test_switch_engine_profile_evidence_names_switch_engine_or_exos_vm():
    # xt-nazvy: ExtremeXOS is the former name of Switch Engine; the virtual switch is EXOS-VM
    loaded = profiles.load_profiles()
    names = {record.platform for (platform, _), profile in loaded.items() if platform == "exos"
             for record in profile.measured_evidence}
    assert not {"ExtremeXOS", "ExtremeXOS VM"} & names
    assert {"Switch Engine", "EXOS-VM"} <= names
    evidence = [record.platform for (platform, _), profile in loaded.items() if platform == "exos"
                for record in profile.measured_evidence if record.platform in ("Switch Engine", "EXOS-VM")]
    assert (evidence.count("Switch Engine"), evidence.count("EXOS-VM")) == (19, 19)


def test_shipped_profile_texts_name_no_internal_documents_or_accounts():
    sources = {name: path for name, _, _, path in profiles.profile_sources()}
    names = sorted(sources)
    assert len([name for name in names if not name.startswith(("fabric-engine-", "linux-", "ruckus-zoneflex-"))]) == 422
    account_firewall = {"linux-local-user.json", "linux-ssh-key.json", "linux-firewall-rule.json"}
    assert account_firewall <= set(names)
    names = sorted(set(names) - account_firewall)
    assert len([name for name in names if name.startswith("linux-")]) == 5
    names = sorted(set(names) | account_firewall)
    assert "fabric-engine-startup-config.json" in names
    assert [name for name in names if name.startswith("ruckus-zoneflex-")] == [
        "ruckus-zoneflex-device-name.json", "ruckus-zoneflex-management-access.json", "ruckus-zoneflex-ntp.json",
        "ruckus-zoneflex-radio.json", "ruckus-zoneflex-snmp.json", "ruckus-zoneflex-syslog.json",
        "ruckus-zoneflex-wlan-vlan.json", "ruckus-zoneflex-wlan.json",
    ]
    assert {"fortios-firewall-address6.json", "fortios-firewall-addrgrp6.json",
            "fortios-router-static6.json"} <= set(names)
    for name in names:
        text = sources[name].read_text(encoding="utf-8")
        for marker in ("docs/t167", "not releasable", "netops-test-", " branch "):
            assert marker not in text, (name, marker)


@pytest.mark.parametrize(("mutate", "fragment"), [
    (lambda data: data.update(extra=1), "profile fields differ"),
    (lambda data: data.update(versions=[]), "at least one tested version"),
    (lambda data: data.update(ops=["create", "replace"]), "ops must be a subset"),
    (lambda data: data.update(key_pattern="[a-z]+"), "must be anchored"),
    (lambda data: data.update(key_pattern="^([$"), "does not compile"),
    (lambda data: data["attributes"]["comment"].update(type="blob"), "unknown type"),
    (lambda data: data["attributes"]["comment"].pop("max_length"), "needs max_length"),
    (lambda data: data["attributes"]["comment"].update(shell=True), "unknown fields"),
    (lambda data: data["attributes"]["subnet"].update(required_on_create=True, unset=True),
     "both required and unsettable"),
    (lambda data: data.update(volatile=["uuid", "comment"]), "listed twice"),
    (lambda data: data.update(inverse_identity_changes={"delete": ["subnet"]}), "must be a volatile"),
    (lambda data: data.update(reserved_values={"color": ["1"]}), "unknown attribute"),
    (lambda data: data.update(rollback_evidence=""), "rollback evidence"),
    (lambda data: data.update(platform="vyos"), "unknown platform"),
    # O10 (A1.4): measured is explicit and a measured profile names its live measurements
    (lambda data: data.pop("measured"), "missing ['measured']"),
    (lambda data: data.pop("measured_evidence"), "needs measured_evidence"),
    (lambda data: data.update(measured_evidence=[]), "needs measured_evidence"),
    (lambda data: data.update(measured=False), "belongs only to a measured profile"),
    # an explicit null is a stated field: a disabled profile must omit measured_evidence entirely
    (lambda data: data.update(measured=False, measured_evidence=None), "belongs only to a measured profile"),
    (lambda data: data.update(measured_evidence=None), "needs measured_evidence"),
    (lambda data: data["measured_evidence"][0].pop("date"), "records need exactly"),
    (lambda data: data["measured_evidence"][0].update(lab="x"), "records need exactly"),
    (lambda data: data["measured_evidence"][0].update(platform=""), "platform must be a non-empty string"),
    (lambda data: data["measured_evidence"][0].update(version="7.6.9 build4000"), "version of the profile"),
    (lambda data: data["measured_evidence"][0].update(date="2026-13-01"), "YYYY-MM-DD, YYYY-MM or null"),
    (lambda data: data["measured_evidence"][0].update(date="23.11.2026"), "YYYY-MM-DD, YYYY-MM or null"),
    # the whole string is a real calendar date: no impossible day, no trailing line break
    (lambda data: data["measured_evidence"][0].update(date="2026-02-31"), "YYYY-MM-DD, YYYY-MM or null"),
    (lambda data: data["measured_evidence"][0].update(date="2026-11-31"), "YYYY-MM-DD, YYYY-MM or null"),
    (lambda data: data["measured_evidence"][0].update(date="2026-11-19\n"), "YYYY-MM-DD, YYYY-MM or null"),
    (lambda data: data["measured_evidence"][0].update(date="2026-11\n"), "YYYY-MM-DD, YYYY-MM or null"),
    (lambda data: data["measured_evidence"][0].update(date="2026-00"), "YYYY-MM-DD, YYYY-MM or null"),
    (lambda data: data["measured_evidence"][0].update(date="20261119"), "YYYY-MM-DD, YYYY-MM or null"),
    (lambda data: data["measured_evidence"][0].update(date=20261119), "YYYY-MM-DD, YYYY-MM or null"),
    (lambda data: data["measured_evidence"][0].update(version="8.0.0 build0167-patch1"), "version of the profile"),
    (lambda data: data["measured_evidence"][0].update(version=["8.0.0 build0167"]), "version of the profile"),
    (lambda data: data["measured_evidence"][0].update(operations=[]), "non-empty subset"),
    (lambda data: data["measured_evidence"][0].update(operations=["apply", "probe"]), "non-empty subset"),
    (lambda data: [record.update(operations=["undo"]) for record in data["measured_evidence"]], "live write (apply)"),
])
def test_profile_validation_is_strict(mutate, fragment):
    data = copy.deepcopy(shipped())
    mutate(data)
    with pytest.raises(profiles.ProfileError) as caught:
        profiles.parse_profile(data)
    assert fragment in str(caught.value)


@pytest.mark.parametrize("date", ["2026-11-19", "2024-02-29", "2026-11", None])
def test_evidence_date_accepts_a_day_a_month_or_null(date):
    data = copy.deepcopy(shipped())
    data["measured_evidence"][0]["date"] = date
    assert profiles.parse_profile(data).measured_evidence[0].date == date


def test_profile_preserves_complete_lab_provenance():
    data = copy.deepcopy(shipped())
    fields = {"change_id": "a" * 32, "device": "fw-lab", "plan_sha256": "b" * 64, "lab": True}
    data["measured_evidence"][0].update(fields)
    record = profiles.parse_profile(data).measured_evidence[0]
    assert {field: getattr(record, field) for field in fields} == fields
    incomplete = copy.deepcopy(data)
    del incomplete["measured_evidence"][0]["plan_sha256"]
    with pytest.raises(profiles.ProfileError) as caught:
        profiles.parse_profile(incomplete)
    assert all(field in str(caught.value) for field in fields)
    data["measured_evidence"][0]["plan_sha256"] = "invalid"
    with pytest.raises(profiles.ProfileError, match="invalid lab plan_sha256"):
        profiles.parse_profile(data)


def test_disabled_profile_without_evidence_loads():
    data = copy.deepcopy(shipped())
    data["measured"] = False
    data.pop("measured_evidence")
    assert profiles.parse_profile(data).measured_evidence == ()


def test_evidence_keeps_the_full_patch_build_and_maps_it_to_the_profile_version():
    from importlib import resources
    path = resources.files(profiles.plugin_host.xt_layer("plan")) / "profiles" / "exos-ntp-server.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert "33.7.1.6" in data["versions"]
    record = next(item for item in data["measured_evidence"] if item["version"].startswith("33.7.1.6"))
    assert record["version"] == "33.7.1.6-patch1-11"
    parsed = profiles.parse_profile(data).measured_evidence
    assert [(item.version, item.profile_version) for item in parsed if item.platform == "X440-G2"] == [
        ("33.7.1.6-patch1-11", "33.7.1.6")]
    record["version"] = "33.7.1.6-1"
    with pytest.raises(profiles.ProfileError, match="version of the profile"):
        profiles.parse_profile(data)


def test_evidence_refuses_stacked_exos_patch_suffixes():
    from importlib import resources
    path = resources.files(profiles.plugin_host.xt_layer("plan")) / "profiles" / "exos-ntp-server.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["versions"].append("33.7.1.6-patch1")
    record = next(item for item in data["measured_evidence"] if item["version"].startswith("33.7.1.6"))
    record["version"] = "33.7.1.6-patch1-patch2"
    with pytest.raises(profiles.ProfileError, match="version of the profile"):
        profiles.parse_profile(data)


@pytest.mark.parametrize("request_id", ["request1\n", "request1\r", "short", "r" * 65, None])
def test_store_request_refuses_an_invalid_id_before_read(tmp_path, monkeypatch, request_id):
    store = Store(tmp_path / "state")

    def unexpected_read(*args):
        raise AssertionError("invalid request ID reached document lookup")

    monkeypatch.setattr(store, "_document", unexpected_read)
    assert store.request(request_id) is None


@pytest.mark.parametrize("request_id", ["request1", "Req_.:-1", "r" * 64])
def test_store_request_preserves_a_valid_id_and_fingerprint(tmp_path, request_id):
    request = parse_request(request_bytes(device="fw-1", request_id=request_id))
    fingerprint = request.fingerprint()
    store = Store(tmp_path / "state")
    store.remember_request(request_id, "a" * 32, fingerprint, "fw-1")
    assert store.request(request_id) == {
        "request_id": request_id,
        "change_id": "a" * 32,
        "request_sha256": fingerprint,
        "device": "fw-1",
    }
    assert parse_request(request_bytes(device="fw-1", request_id=request_id)).fingerprint() == fingerprint


def test_key_only_tables_are_named_and_hold_no_attributes():
    # A key-only table proves the presence of its key; an empty attribute object is accepted only for these tables
    # and the attribute-free operations, never for another table.
    loaded = profiles.load_profiles()
    named = {(platform, table) for platform, tables in profiles.KEY_ONLY_TABLES.items() for table in tables}
    assert named <= set(loaded)
    assert all(loaded[key].attributes == {} for key in named)
    data = json.loads((profiles.resources.files(profiles.plugin_host.xt_layer("plan")) / "profiles" / "exos-dns-suffix.json").read_text())
    assert profiles.parse_profile(data).attributes == {}
    other = dict(data, table="syslog-host")
    with pytest.raises(profiles.ProfileError, match="attributes must be a non-empty object"):
        profiles.parse_profile(other)
