#!/usr/bin/env python3
"""Dependency-free authentication and phase-1 query-boundary tests."""

from __future__ import annotations

from base64 import b64encode, urlsafe_b64encode
import ast
from contextlib import contextmanager
import importlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import types

from conftest import FORTIOS_STATUS
from netops_core.hostkey import fingerprint_of
from netops_helper.auth import (
    AuthenticationContextError,
    AuthenticationMaterialError,
    EgressScopeError,
    PolicyScopeError,
    TargetAuth,
    _normalize_credential,
)
from netops_helper import plugin_host
from netops_core.plugins.cs.read.query_catalog.cisco import IOS_QUERIES, IOS_XE_QUERIES, NXOS_QUERIES
from netops_core.plugins.ru.read.query_catalog.catalog_ruckus_zoneflex import QUERIES as RUCKUS_ZONEFLEX_QUERIES
from netops_helper.query_catalog import (
    ARISTA_EOS_QUERIES,
    FORTIADC_QUERIES,
    FORTINET_QUERIES,
    JUNIPER_JUNOS_ELS_QUERIES,
    JUNIPER_JUNOS_QUERIES,
    READ_QUERIES as AUTHORITY_READ_QUERIES,
)
from netops_helper.query_catalog.model import Query, Slot
from netops_helper.read_policy import (
    PLATFORM_MAP,
    READ_QUERIES,
    _validate_query_catalogs,
    normalize_platform,
    public_query_catalog,
    public_query_metadata,
    render_read_query,
    validate_inventory_item,
    validate_query_inventory,
)

LINUX_QUERIES = AUTHORITY_READ_QUERIES["linux"]
RUCKUS_UNLEASHED_QUERIES = AUTHORITY_READ_QUERIES["ruckus_unleashed"]

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'


TEST_ADDRESS = str(ipaddress.IPv4Address((192 << 24) | (2 << 8) | 10))
TEST_IPV6_ADDRESS = str(ipaddress.IPv6Address((0x20010DB8 << 96) | 10))
HOST_KEY_PIN = fingerprint_of(b64encode(b"engine-contract-host-key").decode("ascii"))
PRIVATE_KEY = f"{_PEM_BEGIN} OPENSSH PRIVATE KEY-----\n" + "replace-me\n" * 4 + "-----END OPENSSH PRIVATE KEY-----\n"
_MISSING = object()


def _unload_engine(engine) -> None:
    """Forget the engine together with its parts: a part left behind would keep serving the forgotten engine."""
    package = sys.modules.get("netops_helper")
    for path in (Path(engine.__file__), *_engine_parts(Path(engine.__file__).parent)):
        module = sys.modules.pop("netops_helper." + path.stem, None)
        if package is not None and module is not None and getattr(package, path.stem, None) is module:
            delattr(package, path.stem)


def _engine_parts(source: Path) -> list[Path]:
    parts = sorted((*source.glob("engine_*.py"), *source.glob("family_*_engine.py"),
                    *source.glob("family_*_page.py")))
    assert parts
    return parts


def _context(**overrides: object) -> str:
    envelope: dict[str, object] = {
        "alias": "device-a",
        "host": TEST_ADDRESS,
        "port": 22,
        "login": "reader",
        "credential_kind": "password",
        "secret": "ssh-secret",
        "host_key_fingerprint": HOST_KEY_PIN,
        "account_role": "read-only",
        "ssh_platform": None,
        "enabled_queries": [],
        "egress": {
            "addresses": [TEST_ADDRESS],
            "tcp_ports": [],
            "udp_ports": [161],
            "tcp_port_ranges": [],
            "udp_port_ranges": [],
            "allow_icmp": False,
            "allow_dns": False,
            "tls_server_names": [],
        },
    }
    for name, value in overrides.items():
        if value is _MISSING:
            envelope.pop(name, None)
        else:
            envelope[name] = value
    raw = json.dumps(envelope).encode("utf-8")
    return urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _snmp_usm(**changes):
    material = {
        "user": "monitor", "auth_protocol": "sha256",
        "auth_key": "snmp-auth-secret", "priv_protocol": "aes128",
        "priv_key": "snmp-priv-secret",
    }
    material.update(changes)
    return material


def test_snmp_usm_is_optional_for_non_snmp_tools() -> None:
    auth = TargetAuth.decode("device-a", _context())
    assert auth.snmp_usm is None
    try:
        auth.require_snmp_usm()
    except AuthenticationMaterialError as exc:
        assert exc.error_code == "auth_material"
    else:
        raise AssertionError("missing SNMPv3 authPriv material was accepted")


def test_snmp_usm_keys_are_part_of_secret_set() -> None:
    auth = TargetAuth.decode("device-a", _context(snmp_usm=_snmp_usm()))
    assert auth.require_snmp_usm() == _snmp_usm()
    assert auth.secrets == ("ssh-secret", "snmp-auth-secret", "snmp-priv-secret")


def test_equal_snmp_and_ssh_secrets_are_accepted() -> None:
    auth = TargetAuth.decode(
        "device-a",
        _context(snmp_usm=_snmp_usm(auth_key="ssh-secret", priv_key="ssh-secret")),
    )
    assert auth.require_snmp_usm()["priv_key"] == "ssh-secret"
    assert auth.secrets == ("ssh-secret",)


def test_non_ascii_snmp_and_ssh_secrets_are_utf8() -> None:
    material = _snmp_usm(auth_key="snmp-secret-ž", priv_key="snmp-secret-č")
    auth = TargetAuth.decode(
        "device-a", _context(secret="ssh-secret-ž", snmp_usm=material),
    )
    assert auth.require_snmp_usm() == material
    shared = _snmp_usm(auth_key="same-secret-é", priv_key="same-secret-é")
    assert TargetAuth.decode(
        "device-a", _context(secret="same-secret-é", snmp_usm=shared),
    ).require_snmp_usm() == shared


def test_direct_snmp_accessor_rejects_malformed_material_cleanly() -> None:
    for material in (
        7, _snmp_usm(auth_key=chr(0xD800)),
        _snmp_usm(priv_key=7), _snmp_usm(priv_protocol="none"),
    ):
        auth = TargetAuth(
            "device-a", TEST_ADDRESS, 22, "reader", "account-secret",
            HOST_KEY_PIN, snmp_usm=material,
        )
        try:
            auth.require_snmp_usm()
        except AuthenticationMaterialError as exc:
            assert exc.error_code == "auth_material"
        except (AttributeError, TypeError, UnicodeError) as exc:
            raise AssertionError(
                "malformed direct SNMP material escaped as a raw exception"
            ) from exc
        else:
            raise AssertionError("malformed direct SNMP material was accepted")


def test_unsafe_snmp_usm_and_legacy_community_are_invalid() -> None:
    for value in (None, _snmp_usm(auth_key="short"), _snmp_usm(priv_key="bad" + chr(10) + "value")):
        try:
            TargetAuth.decode("device-a", _context(snmp_usm=value))
        except AuthenticationContextError:
            pass
        else:
            raise AssertionError("unsafe SNMPv3 authPriv material was accepted")
    try:
        TargetAuth.decode("device-a", _context(snmp_community="legacy-secret"))
    except AuthenticationContextError:
        pass
    else:
        raise AssertionError("legacy SNMP community envelope was accepted")


def test_identity_types_and_top_level_fields_fail_closed() -> None:
    invalid = (
        {"port": True},
        {"alias": 7},
        {"host": 7},
        {"login": ["reader"]},
        {"secret": {"secret": True}},
        {"credential_kind": "agent"},
        {"host_key_fingerprint": "SHA256:short"},
        {"password": "a-refused-legacy-field"},
        {"known_hosts": "a-refused-legacy-field"},
        {"account_role": ["read-only"]},
        {"fortios_output_standard_verified": 1},
        {"unexpected_field": True},
        {"https_endpoints": []},
    )
    for override in invalid:
        try:
            TargetAuth.decode("device-a", _context(**override))
        except AuthenticationContextError:
            pass
        else:
            raise AssertionError(f"unsafe identity envelope was accepted: {tuple(override)}")


def test_hostname_requires_dns_and_explicit_addresses_during_decode() -> None:
    base = {
        "addresses": [TEST_ADDRESS],
        "tcp_ports": [],
        "udp_ports": [],
        "tcp_port_ranges": [],
        "udp_port_ranges": [],
        "allow_icmp": False,
        "allow_dns": False,
        "tls_server_names": [],
    }
    for egress in (
        base,
        {**base, "addresses": [], "allow_dns": True},
    ):
        try:
            TargetAuth.decode("device-a", _context(host="device.invalid", egress=egress))
        except EgressScopeError:
            pass
        else:
            raise AssertionError("hostname without DNS/address scope was accepted")
    allowed = TargetAuth.decode(
        "device-a",
        _context(
            host="device.invalid",
            egress={**base, "allow_dns": True},
        ),
    )
    assert allowed.host == "device.invalid"


def test_policy_fields_are_mandatory_and_egress_shape_is_exact() -> None:
    for field in ("ssh_platform", "enabled_queries", "egress"):
        try:
            TargetAuth.decode("device-a", _context(**{field: _MISSING}))
        except AuthenticationContextError:
            pass
        else:
            raise AssertionError(f"missing {field} was accepted")

    egress = {
        "addresses": [TEST_ADDRESS],
        "tcp_ports": [],
        "udp_ports": [],
        "tcp_port_ranges": [],
        "udp_port_ranges": [],
        "allow_icmp": False,
        "allow_dns": False,
        "tls_server_names": [],
        "unexpected": [],
    }
    try:
        TargetAuth.decode("device-a", _context(egress=egress))
    except AuthenticationContextError:
        pass
    else:
        raise AssertionError("unexpected egress field was accepted")


def test_range_wire_shape_and_duplicates_fail_closed() -> None:
    base = {
        "addresses": [TEST_ADDRESS],
        "tcp_ports": [],
        "udp_ports": [],
        "tcp_port_ranges": [],
        "udp_port_ranges": [],
        "allow_icmp": False,
        "allow_dns": False,
        "tls_server_names": [],
    }
    invalid = (
        {**base, "tcp_port_ranges": [{"start": 1000, "end": 2000}]},
        {**base, "tcp_port_ranges": [[1000, 2000], [1500, 2500]]},
        {**base, "addresses": [TEST_ADDRESS, TEST_ADDRESS]},
        {**base, "udp_ports": [161, 161]},
        {
            **base,
            "tcp_ports": [1500],
            "tcp_port_ranges": [[1000, 2000]],
        },
        {
            **base,
            "udp_ports": [1500],
            "udp_port_ranges": [[1000, 2000]],
        },
    )
    for egress in invalid:
        try:
            TargetAuth.decode("device-a", _context(egress=egress))
        except AuthenticationContextError:
            pass
        else:
            raise AssertionError("malformed or duplicate egress value was accepted")


def test_envelope_collections_are_canonical_unique_and_control_free() -> None:
    invalid = (
        {"sftp_roots": ["/safe//log"]},
        {"sftp_roots": ["/safe", "/safe"]},
        {"read_inventory": {"interfaces": ["port3", "port3"]}},
        {"read_inventory": {"interfaces": ["port" + chr(0) + "3"]}},
        {"read_inventory": {"interfaces": ["Ethernet1/1;show"]}},
        {"read_inventory": {"services": ["service" + chr(127)]}},
        {"read_inventory": {"services": ["sshd --now"]}},
        {"read_inventory": {"addresses": [TEST_ADDRESS, TEST_ADDRESS]}},
        {"read_inventory": {"addresses": ["2001:0db8::10"]}},
        {"read_inventory": {"switches": ["switch" + chr(127)]}},
        {"read_inventory": {"switches": ["switch|show"]}},
    )
    for override in invalid:
        try:
            TargetAuth.decode("device-a", _context(**override))
        except AuthenticationContextError:
            pass
        else:
            raise AssertionError(f"unsafe collection was accepted: {tuple(override)}")


def test_auth_accepts_every_platform_alias_with_a_known_query() -> None:
    for alias, canonical in PLATFORM_MAP.items():
        query = next(iter(READ_QUERIES[canonical]))
        options = {}
        if canonical in {"fabric_engine", "ruckus_zoneflex"}:
            from test_fabric_engine_public import HOST_KEY, PIN

            options = {"host_key": HOST_KEY, "host_key_fingerprint": PIN}
        auth = TargetAuth.decode(
            "device-a",
            _context(ssh_platform=alias, enabled_queries=[query], **options),
        )
        assert auth.ssh_platform == canonical
        assert auth.enabled_queries == (query,)
        assert auth.require_ssh_query(alias, query) == canonical


def test_envelope_carries_the_canonical_platform_and_either_credential_kind() -> None:
    exos = TargetAuth.decode(
        "device-a",
        _context(
            ssh_platform="exos",
            enabled_queries=[next(iter(READ_QUERIES["exos"]))],
        ),
    )
    assert exos.ssh_platform == "exos"
    assert TargetAuth.decode("device-a", _context(ssh_platform="fortios")).ssh_platform == "fortinet"
    keyed = TargetAuth.decode(
        "device-a", _context(credential_kind="ssh-key", secret=PRIVATE_KEY),
    )
    assert keyed.credential_kind == "ssh-key"
    assert keyed.secrets == (PRIVATE_KEY,)
    assert keyed.host_key_fingerprint == HOST_KEY_PIN
    invalid = (
        {"credential_kind": "ssh-key", "secret": "not-a-private-key"},
        {"credential_kind": "ssh-agent"},
        {"credential_kind": _MISSING},
        {"secret": _MISSING},
        {"host_key_fingerprint": _MISSING},
        {"host_key_fingerprint": "SHA256:" + "a" * 42},
        {"legacy_ssh": "ssh-rsa"},
    )
    for override in invalid:
        try:
            TargetAuth.decode("device-a", _context(**override))
        except AuthenticationContextError:
            pass
        else:
            raise AssertionError(f"unsafe credential envelope was accepted: {tuple(override)}")


def test_ssh_key_credentials_accept_complete_private_key_headers() -> None:
    for label in (
        "OPENSSH PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY",
        "PRIVATE KEY", "ENCRYPTED PRIVATE KEY",
    ):
        for newline in ("\n", "\r\n"):
            document = f"-----BEGIN {label}-----{newline}" + "fixture-text" * 8
            assert _normalize_credential("ssh-key", document) == ("ssh-key", document)


def test_ssh_key_credentials_refuse_other_document_headers() -> None:
    for prefix in (
        "-----BEGIN PUBLIC KEY-----\n",
        "-----BEGIN CERTIFICATE-----\n",
        "-----BEGIN \n",
        f"{_PEM_BEGIN} OPENSSH PRIVATE KEY----- suffix\n",
        "ordinary text\n",
    ):
        document = prefix + "fixture-text" * 8
        try:
            _normalize_credential("ssh-key", document)
        except ValueError:
            pass
        else:
            raise AssertionError("a non-private-key header was accepted")


def test_ssh_key_credentials_preserve_utf8_byte_bounds() -> None:
    header = f"{_PEM_BEGIN} OPENSSH PRIVATE KEY-----\n"
    for size in (64, 65_536):
        document = header + "x" * (size - len(header))
        assert _normalize_credential("ssh-key", document) == ("ssh-key", document)
    for size in (63, 65_537):
        document = header + "x" * (size - len(header))
        try:
            _normalize_credential("ssh-key", document)
        except ValueError:
            pass
        else:
            raise AssertionError("an out-of-bounds private-key document was accepted")

def test_query_parameters_do_not_coerce_non_string_values() -> None:
    for platform, query, parameters in (
        (7, "interface_details", {"interface": "port3"}),
        ("fortios", 7, {"interface": "port3"}),
        ("fortios", "interface_details", {"interface": 3}),
        ("fortios", "interface_details", [("interface", "port3")]),
    ):
        try:
            render_read_query(
                platform, query, parameters, {"interfaces": ("port3",)},
            )
        except ValueError:
            pass
        else:
            raise AssertionError("non-string query input was coerced")


def test_query_and_egress_capabilities_are_explicit() -> None:
    auth = TargetAuth.decode(
        "device-a",
        _context(ssh_platform="fortios", enabled_queries=["arp_table"]),
    )
    assert auth.require_ssh_query("fortios", "arp_table") == "fortinet"
    for platform, query in (("linux", "neighbors"), ("fortios", "routing_table")):
        try:
            auth.require_ssh_query(platform, query)
        except PolicyScopeError:
            pass
        else:
            raise AssertionError("unenrolled SSH capability was accepted")
    try:
        auth.require_tcp_port(443)
    except EgressScopeError:
        pass
    else:
        raise AssertionError("unenrolled TCP port was accepted")


def test_catalog_authority_and_platform_aliases_are_exact() -> None:
    expected_authorities = {
        "linux": LINUX_QUERIES,
        "fortinet": FORTINET_QUERIES,
        "exos": plugin_host.xt_layer("read.query_catalog.extreme").QUERIES,
        "fabric_engine": plugin_host.xt_layer("read.query_catalog.catalog_fabric_engine").QUERIES,
        "cisco_ios": IOS_QUERIES,
        "cisco_xe": IOS_XE_QUERIES,
        "cisco_nxos": NXOS_QUERIES,
        "arista_eos": ARISTA_EOS_QUERIES,
        "juniper_junos": JUNIPER_JUNOS_QUERIES,
        "juniper_junos_els": JUNIPER_JUNOS_ELS_QUERIES,
        "ruckus_unleashed": RUCKUS_UNLEASHED_QUERIES,
        "ruckus_zoneflex": RUCKUS_ZONEFLEX_QUERIES,
        "fortiadc": FORTIADC_QUERIES,
    }
    assert READ_QUERIES is AUTHORITY_READ_QUERIES
    assert set(READ_QUERIES) == set(expected_authorities)
    for platform, authority in expected_authorities.items():
        assert READ_QUERIES[platform] is authority

    expected_aliases = {
        "linux": "linux",
        "fortinet": "fortinet",
        "fortios": "fortinet",
        "exos": "exos",
        "extreme_exos": "exos",
        "extreme_switch_engine": "exos",
        "fabric_engine": "fabric_engine",
        "extreme_fabric_engine": "fabric_engine",
        "fabric engine": "fabric_engine",
        "vsp": "fabric_engine",
        "voss": "fabric_engine",
        "cisco_ios": "cisco_ios",
        "cisco_xe": "cisco_xe",
        "cisco_nxos": "cisco_nxos",
        "arista_eos": "arista_eos",
        "juniper_junos": "juniper_junos",
        "juniper_junos_els": "juniper_junos_els",
        "ruckus_unleashed": "ruckus_unleashed",
        "ruckus_zoneflex": "ruckus_zoneflex",
        "fortiadc": "fortiadc",
    }
    assert PLATFORM_MAP == expected_aliases
    for alias, canonical in expected_aliases.items():
        assert normalize_platform(alias) == canonical
    assert normalize_platform("FORTIOS") == "fortinet"
    for unsupported in ("extreme_switch", "junos_els", "nxos", 7):
        try:
            normalize_platform(unsupported)
        except ValueError:
            pass
        else:
            raise AssertionError("unsupported platform alias was accepted")


def test_ip_address_families_are_enforced_and_canonicalized() -> None:
    normalized, command = render_read_query(
        "cisco_ios",
        "route_lookup",
        {"address": TEST_ADDRESS},
        {"addresses": (TEST_ADDRESS,)},
    )
    assert (normalized, command) == (
        "cisco_ios",
        f"show ip route {TEST_ADDRESS}",
    )
    normalized, command = render_read_query(
        "cisco_nxos",
        "ipv6_route_lookup",
        {"address": TEST_IPV6_ADDRESS},
        {"addresses": (TEST_IPV6_ADDRESS,)},
    )
    assert (normalized, command) == (
        "cisco_nxos",
        f"show ipv6 route {TEST_IPV6_ADDRESS}",
    )

    wrong_family = (
        ("cisco_ios", "route_lookup", TEST_IPV6_ADDRESS),
        ("cisco_nxos", "ipv6_route_lookup", TEST_ADDRESS),
    )
    for platform, query, address in wrong_family:
        try:
            render_read_query(
                platform,
                query,
                {"address": address},
                {"addresses": (address,)},
            )
        except ValueError:
            pass
        else:
            raise AssertionError("wrong IP address family was accepted")

    assert validate_inventory_item("addresses", TEST_ADDRESS) == TEST_ADDRESS
    assert (
        validate_inventory_item("addresses", TEST_IPV6_ADDRESS)
        == TEST_IPV6_ADDRESS
    )
    noncanonical = (
        "2001:0db8:0000:0000:0000:0000:0000:000a",
        "2001:DB8::A",
        "192.002.000.010",
    )
    for address in noncanonical:
        try:
            validate_inventory_item("addresses", address)
        except ValueError:
            pass
        else:
            raise AssertionError("noncanonical IP address was accepted")


def _render_interface(platform: str, query: str, value: str) -> str:
    _, command = render_read_query(
        platform,
        query,
        {"interface": value},
        {"interfaces": (value,)},
    )
    return command


def test_extreme_physical_port_kind_is_single_and_canonical() -> None:
    for value in ("1", "24", "1:1", "8:48", "1/47", "2:49:4"):
        assert value in _render_interface(
            "exos",
            "interface_details",
            value,
        )

    invalid = (
        "all",
        "tag",
        "1:1-1:48",
        "1:1,1:2",
        "1:*",
        "*:1",
        "1:1 1:2",
        "port 1:1",
        "01",
        "0",
        "0:1",
        "1:0",
        "1:01",
        "1:1:0",
        "1000",
        "1:1000",
        "1:1:1000",
        "1/1/1",
        "1:1/1",
        "1/1:1",
        "1//1",
        "1::1",
        "1:1:1:1",
        "1:1 no-refresh",
    )
    for value in invalid:
        try:
            _render_interface(
                "exos",
                "interface_details",
                value,
            )
        except ValueError:
            pass
        else:
            raise AssertionError("unsafe Extreme physical port was accepted")


def test_eos_and_junos_slot_kinds_accept_only_canonical_forms() -> None:
    eos_positive = (
        ("interface_details", "Ethernet1"),
        ("interface_details", "Ethernet3/1"),
        ("interface_details", "Management1"),
        ("interface_details", "Port-Channel10"),
        ("interface_details", "Loopback0"),
        ("interface_details", "Vlan4094"),
        ("interface_optics", "Ethernet3/1"),
        ("lldp_neighbors_interface", "Management1"),
        ("lacp_peer_interface", "Ethernet3/1"),
        ("stp_interface", "Ethernet1"),
        ("ospf_neighbors_interface", "Vlan4094"),
    )
    for query, value in eos_positive:
        assert value in _render_interface("arista_eos", query, value)

    junos_positive = (
        ("interface_details", "xe-0/0/1"),
        ("interface_details", "ge-1/0/47.0"),
        ("interface_details", "ae0"),
        ("interface_details", "ae0.0"),
        ("interface_details", "irb.500"),
        ("interface_details", "lo0.0"),
        ("interface_details", "reth1.0"),
        ("interface_optics", "xe-0/0/1"),
        ("arp_interface", "ge-1/0/47.0"),
        ("ipv6_neighbors_interface", "irb.500"),
        ("lacp_interface", "ae0"),
        ("lacp_interface", "et-0/0/0"),
        ("lacp_interface", "ge-1/0/47"),
    )
    for query, value in junos_positive:
        assert value in _render_interface("juniper_junos", query, value)

    invalid = (
        ("arista_eos", "interface_details", "Et1"),
        ("arista_eos", "interface_details", "ethernet1"),
        ("arista_eos", "interface_details", "Ethernet1;show"),
        ("arista_eos", "interface_details", "Ethernet 1"),
        ("arista_eos", "interface_details", "Port-Channel-1"),
        ("arista_eos", "interface_details", "Vlan0/1"),
        ("arista_eos", "interface_details", "../Ethernet1"),
        ("arista_eos", "interface_optics", "Port-Channel10"),
        ("arista_eos", "lldp_neighbors_interface", "Loopback0"),
        ("arista_eos", "lacp_peer_interface", "Vlan4094"),
        ("arista_eos", "lacp_peer_interface", "Port-Channel10"),
        ("arista_eos", "lacp_peer_interface", "Management1"),
        ("arista_eos", "stp_interface", "Loopback0"),
        ("juniper_junos", "interface_details", "GE-0/0/0"),
        ("juniper_junos", "interface_details", "../ge-0/0/0"),
        ("juniper_junos", "interface_details", "ge-0/0/0 terse"),
        ("juniper_junos", "interface_optics", "ge-0/0/0.0"),
        ("juniper_junos", "interface_optics", "ae0"),
        ("juniper_junos", "arp_interface", "ge-0/0/0"),
        ("juniper_junos", "arp_interface", "ae0"),
        ("juniper_junos", "lacp_interface", "ae0.0"),
        ("juniper_junos", "lacp_interface", "reth1"),
    )
    for platform, query, value in invalid:
        try:
            _render_interface(platform, query, value)
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"unsafe {platform} interface was accepted for {query}"
            )


def test_eos_lacp_peer_slot_accepts_only_member_ethernet() -> None:
    for value in ("Ethernet8", "Ethernet3/1", "Ethernet1/2/3"):
        assert _render_interface(
            "arista_eos", "lacp_peer_interface", value,
        ) == f"show lacp interface {value} peer"

    for value in ("Port-Channel67", "Port-Channel1"):
        try:
            _render_interface("arista_eos", "lacp_peer_interface", value)
        except ValueError as exc:
            assert "member Ethernet interface" in str(exc), str(exc)
        else:
            raise AssertionError(f"{value} was accepted for lacp_peer_interface")

    for value in ("Management1", "Loopback0", "Vlan10", "Port-Channel10.100"):
        try:
            _render_interface("arista_eos", "lacp_peer_interface", value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{value} was accepted for lacp_peer_interface")

    validate_query_inventory(
        "arista_eos", ("lacp_peer_interface",), {"interfaces": ("Ethernet8",)},
    )
    try:
        validate_query_inventory(
            "arista_eos",
            ("lacp_peer_interface",),
            {"interfaces": ("Port-Channel67",)},
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Port-Channel enrolled only for lacp_peer_interface")


def test_public_inventory_validator_is_exact_and_fail_closed() -> None:
    accepted = (
        ("interfaces", "port3", "port3"),
        ("services", "sshd.service", "sshd.service"),
        ("addresses", TEST_ADDRESS, TEST_ADDRESS),
        ("switches", "switch-1", "switch-1"),
    )
    for category, value, expected in accepted:
        assert validate_inventory_item(category, value) == expected

    rejected = (
        ("unknown", "value"),
        ("interfaces", ""),
        ("interfaces", "port 3"),
        ("interfaces", "port3;show"),
        ("interfaces", "port3" + chr(0)),
        ("services", "sshd/service"),
        ("services", "service" + chr(127)),
        ("switches", "switch/1"),
        ("addresses", "192.0.2.999"),
        ("addresses", "fe80::1%eth0"),
        (7, "port3"),
        ("interfaces", 7),
    )
    for category, value in rejected:
        try:
            validate_inventory_item(category, value)
        except ValueError:
            pass
        else:
            raise AssertionError("unsafe inventory value was accepted")


def test_public_query_metadata_preserves_legacy_catalog_shape() -> None:
    legacy = public_query_catalog()
    metadata = public_query_metadata()
    assert set(legacy) == set(metadata) == set(READ_QUERIES)
    assert legacy["arista_eos"]["interface_optics"] == ["interfaces"]
    assert metadata["arista_eos"]["interface_optics"] == {
        "command_template": "show interfaces {interface} transceiver",
        "description": (
            "Show transceiver diagnostics for one enrolled physical interface."
        ),
        "high_volume": False,
        "parameters": {
            "interface": {
                "inventory": "interfaces",
                "kind": "eos_physical_interface",
            },
        },
    }
    assert metadata["cisco_ios"]["vlans"]["high_volume"] is True
    for platform, queries in metadata.items():
        for name, query in queries.items():
            extra = {"requires_device_permission", "read_only_account"} if READ_QUERIES[platform][name].read_only_account == "refused" else set()
            assert set(query) == extra | {
                "command_template",
                "description",
                "high_volume",
                "parameters",
            }


def test_command_template_metadata_is_not_an_execution_input() -> None:
    metadata = public_query_metadata()
    for profile, queries in READ_QUERIES.items():
        assert set(metadata[profile]) == set(queries)
        for query_name, query in queries.items():
            assert metadata[profile][query_name]["command_template"] == query.command

    for profile, queries in READ_QUERIES.items():
        for query_name, query in queries.items():
            command_template = metadata[profile][query_name]["command_template"]
            if command_template in queries:
                assert command_template == query_name
                continue
            try:
                render_read_query(profile, command_template, {}, {})
            except ValueError:
                pass
            else:
                raise AssertionError(
                    f"command template was accepted as a query name: {profile}/{query_name}"
                )

    try:
        render_read_query(
            "cisco_ios",
            "version",
            {"command_template": "show version"},
            {},
        )
    except ValueError:
        pass
    else:
        raise AssertionError("command template was accepted as a query parameter")


def test_import_time_catalog_invariant_rejects_invalid_corpus() -> None:
    valid = {
        "cisco_ios": {
            "version": Query("show version", {}, "Show version."),
        },
    }
    _validate_query_catalogs(valid)

    invalid = (
        {"cisco_ios": {"Bad-Name": Query("show version", {}, "Show version.")}},
        {"cisco_ios": {"bad": Query("show version", {}, "")}},
        {
            "cisco_ios": {
                "bad": Query("show version", {}, "Show version.", high_volume=1),
            },
        },
        {"cisco_ios": {"bad": Query("show  version", {}, "Show version.")}},
        {
            "cisco_ios": {
                "bad": Query("show version" + chr(10), {}, "Show version."),
            },
        },
        {
            "cisco_ios": {
                "bad": Query(
                    "show interfaces {missing}",
                    {"interface": Slot("interfaces", "interface")},
                    "Show interface.",
                ),
            },
        },
        {
            "cisco_ios": {
                "bad": Query(
                    "show interfaces {interface}",
                    {"interface": Slot("services", "interface")},
                    "Show interface.",
                ),
            },
        },
        {"linux": {"bad": Query("show version", {}, "Show version.")}},
        {"linux": {"bad": Query("ip link set dev eth0 down", {}, "Show link.")}},
        {
            "linux": {
                "bad": Query("ip route show table all", {}, "Show routes."),
            },
        },
        {
            "linux": {
                "bad": Query(
                    "systemctl --no-pager --full status {service} extra",
                    {"service": Slot("services", "service")},
                    "Show service.",
                ),
            },
        },
        {"fortinet": {"bad": Query("show version", {}, "Show version.")}},
        {
            "fortinet": {
                "bad": Query("diagnose debug enable", {}, "Show debug."),
            },
        },
        {
            "fortinet": {
                "bad": Query(
                    "diagnose sniffer packet any",
                    {},
                    "Show packets.",
                ),
            },
        },
        {
            "fortinet": {
                "bad": Query(
                    "get system full-configuration",
                    {},
                    "Show system.",
                ),
            },
        },
        {"cisco_ios": {"bad": Query("get system status", {}, "Show status.")}},
        {
            "cisco_ios": {
                "bad": Query("show running-config", {}, "Show system."),
            },
        },
        {
            "cisco_nxos": {
                "bad": Query("show key chain", {}, "Show keys."),
            },
        },
        {
            "arista_eos": {
                "bad": Query("show tech-support", {}, "Show system."),
            },
        },
        {"juniper_junos": {"bad": Query("show version", {}, "Show version.")}},
        {
            "juniper_junos": {
                "bad": Query(
                    "show version | match detail | no-more",
                    {},
                    "Show version.",
                ),
            },
        },
    )
    for catalogs in invalid:
        try:
            _validate_query_catalogs(catalogs)
        except RuntimeError:
            pass
        else:
            raise AssertionError("invalid query catalogue was accepted")


def test_vendor_lldp_commands_use_supported_local_read_queries() -> None:
    assert (
        READ_QUERIES["fortinet"]["lldp_summary"].command
        == "diagnose lldp rx neighbor summary"
    )
    assert (
        READ_QUERIES["arista_eos"]["lldp_neighbors"].command
        == "show lldp neighbors"
    )


def test_phase1_catalog_has_no_configuration_export() -> None:
    from netops_core.plugins.ju.read.query_catalog.junos import CONFIG_COMMANDS

    forbidden = (
        "running-config",
        "startup-config",
        "full-configuration",
        "show configuration",
        "backup configuration",
        "execute backup",
    )
    for platform, queries in READ_QUERIES.items():
        for name, query in queries.items():
            if platform == "cisco_nxos" and name == "configuration_sessions":
                assert query.command == "show configuration session summary" and not query.slots
                continue
            if platform in {"juniper_junos", "juniper_junos_els"} and name == "interface_firewall_filter":
                assert query.command == "show configuration interfaces {interface} family inet filter | no-more"
                assert [(key, slot.inventory, slot.kind) for key, slot in query.slots.items()] == [
                    ("interface", "interfaces", "junos_filter_interface")
                ]
                continue
            if platform in {"juniper_junos", "juniper_junos_els"} and name in CONFIG_COMMANDS:
                assert query.command == CONFIG_COMMANDS[name] and not query.slots
                continue
            if platform == "fabric_engine" and name in {"snapshot", "snapshot_vlan"}:
                suffix = " module vlan" if name == "snapshot_vlan" else ""
                assert query.command == "show running-config" + suffix + " | no-more" and not query.slots
                continue
            inspected = f"{name} {query.command}".lower()
            assert not any(marker in inspected for marker in forbidden), inspected


def test_ssh_continuation_cache_uses_absolute_capture_ttl() -> None:
    engine_was_loaded = "netops_helper.engine" in sys.modules
    injected_module_names: list[str] = []
    if not engine_was_loaded:
        icmplib_stub = types.ModuleType("icmplib")
        icmplib_stub.ping = lambda *args, **kwargs: None
        dependency_stubs = {"icmplib": icmplib_stub}
        for name, module in dependency_stubs.items():
            if name not in sys.modules:
                sys.modules[name] = module
                injected_module_names.append(name)

    engine = importlib.import_module("netops_helper.engine")
    target = TargetAuth.decode(
        "device-a",
        _context(
            read_inventory={"interfaces": ["port3"]},
            fortios_output_standard_verified=True,
            ssh_platform="fortios",
            enabled_queries=["interface_details"],
        ),
    )
    calls = {"connections": 0, "commands": 0}
    audit_events: list[dict[str, object]] = []

    class ControlledClock:
        now = 1_000.0

        def monotonic(self) -> float:
            return self.now

    def fake_read(auth: object, platform: str, command: str):
        if command == engine._IDENTITY_COMMAND:
            return 0, FORTIOS_STATUS
        assert platform == "fortinet"
        assert command == "diagnose netlink interface list port3"
        calls["connections"] += 1
        calls["commands"] += 1
        return 0, "x" * 4_000

    clock = ControlledClock()
    original_time = engine.time
    original_connection = engine.read_from_device
    original_record = engine.record
    engine.time = clock
    engine.read_from_device = fake_read
    engine.record = lambda event, **fields: audit_events.append(
        {"event": event, **fields}
    )
    engine._SSH_PAGE_CACHE.clear()
    try:
        first = engine.ssh_read(
            target,
            "fortios",
            "interface_details",
            {"interface": "port3"},
            0,
            1_000,
        )
        cache_key = engine._ssh_cache_key(
            target, "fortinet", "interface_details", {"interface": "port3"},
        )
        cache_key = (*cache_key, first["content_sha256"])
        original_deadline = engine._SSH_PAGE_CACHE[cache_key][0]
        assert original_deadline == clock.now + engine._SSH_CACHE_TTL_SECONDS

        clock.now = original_deadline - 1.0
        second = engine.ssh_read(
            target,
            "fortios",
            "interface_details",
            {"interface": "port3"},
            first["next_offset"],
            1_000,
            first["content_sha256"],
        )
        assert engine._SSH_PAGE_CACHE[cache_key][0] == original_deadline
        assert first["pagination_source"] == "fresh"
        assert second["pagination_source"] == "cached"
        assert first["next_offset"] == second["offset"] == 1_000
        assert second["next_offset"] == 2_000
        assert first["content_sha256"] == second["content_sha256"]

        clock.now = original_deadline + 0.001
        try:
            engine.ssh_read(
                target,
                "fortios",
                "interface_details",
                {"interface": "port3"},
                second["next_offset"],
                1_000,
                first["content_sha256"],
            )
        except ValueError as exc:
            assert str(exc) == "SSH pagination state expired; restart at offset 0"
        else:
            raise AssertionError("SSH continuation survived its original capture TTL")

        assert cache_key not in engine._SSH_PAGE_CACHE
        assert calls == {"connections": 1, "commands": 1}
        assert [event["status"] for event in audit_events] == [
            "started", "ok", "started", "ok",
        ]
    finally:
        engine._SSH_PAGE_CACHE.clear()
        engine.time = original_time
        engine.read_from_device = original_connection
        engine.record = original_record
        if not engine_was_loaded:
            _unload_engine(engine)
            for name in reversed(injected_module_names):
                sys.modules.pop(name, None)


def test_a_continuation_without_its_snapshot_writes_no_audit_record() -> None:
    engine_was_loaded = "netops_helper.engine" in sys.modules
    injected_module_names: list[str] = []
    if not engine_was_loaded and "icmplib" not in sys.modules:
        icmplib_stub = types.ModuleType("icmplib")
        icmplib_stub.ping = lambda *args, **kwargs: None
        sys.modules["icmplib"] = icmplib_stub
        injected_module_names.append("icmplib")

    engine = importlib.import_module("netops_helper.engine")
    target = TargetAuth.decode(
        "device-a",
        _context(
            read_inventory={"interfaces": ["port3"]},
            fortios_output_standard_verified=True,
            ssh_platform="fortios",
            enabled_queries=["interface_details"],
        ),
    )
    reads: list[str] = []
    audit_events: list[dict[str, object]] = []

    def fake_read(auth: object, platform: str, command: str):
        if command == engine._IDENTITY_COMMAND:
            return 0, FORTIOS_STATUS
        reads.append(command)
        return 0, "x" * 4_000

    def read(offset: int, snapshot: str | None = "0" * 64) -> dict:
        return engine.ssh_read(
            target, "fortios", "interface_details", {"interface": "port3"}, offset, 1_000,
            snapshot,
        )

    def refused(offset: int, snapshot: str | None = "0" * 64) -> str:
        try:
            read(offset, snapshot)
        except ValueError as exc:
            return str(exc)
        raise AssertionError("a continuation without a snapshot was answered")

    original_connection = engine.read_from_device
    original_record = engine.record
    engine.read_from_device = fake_read
    engine.record = lambda event, **fields: audit_events.append(
        {"event": event, **fields}
    )
    engine._SSH_PAGE_CACHE.clear()
    expired = "SSH pagination state expired; restart at offset 0"
    try:
        assert refused(1_000) == expired
        assert audit_events == [] and reads == []
        for _ in range(50):
            assert refused(1_000) == expired
        assert audit_events == [] and reads == []

        unnamed = "SSH pagination needs the content_sha256 of its first page; restart at offset 0"
        for snapshot in (None, "", "0" * 63, "A" * 64, 7):
            assert refused(1_000, snapshot) == unnamed
        assert audit_events == [] and reads == []

        first = read(0)
        second = read(first["next_offset"], first["content_sha256"])
        assert second["pagination_source"] == "cached"
        assert second["content_sha256"] == first["content_sha256"]
        assert [event["status"] for event in audit_events] == [
            "started", "ok", "started", "ok",
        ]
        assert audit_events[2]["offset"] == 1_000

        engine._SSH_PAGE_CACHE.clear()
        for _ in range(50):
            assert refused(second["next_offset"], first["content_sha256"]) == expired
        assert len(audit_events) == 4
        assert len(reads) == 1
    finally:
        engine._SSH_PAGE_CACHE.clear()
        engine.read_from_device = original_connection
        engine.record = original_record
        if not engine_was_loaded:
            _unload_engine(engine)
            for name in reversed(injected_module_names):
                sys.modules.pop(name, None)


def test_phase1_server_and_engine_expose_no_generic_body_reads() -> None:
    root = Path(__file__).resolve().parents[1]
    server_tree = ast.parse(
        (root / "src/netops_helper/server.py").read_text(encoding="utf-8")
    )
    source = root / "src/netops_helper"
    plugins = root.parent / "netops-core/src/netops_core/plugins"
    moved = [plugins / package / "read" / f"family_{family}_{part}.py"
             for package, family in (("ar", "eos"), ("cs", "cisco"), ("ju", "junos")) for part in ("engine", "page")]
    engine_tree = ast.Module([
        node
        for path in (source / "engine.py", *_engine_parts(source), *moved)
        for node in ast.parse(path.read_text(encoding="utf-8")).body
    ], [])
    auth_tree = ast.parse(
        (root / "src/netops_helper/auth.py").read_text(encoding="utf-8")
    )

    registered_tools = {
        node.name
        for node in server_tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(
            isinstance(decorator, ast.Attribute)
            and isinstance(decorator.value, ast.Name)
            and decorator.value.id == "mcp"
            and decorator.attr == "tool"
            for decorator in node.decorator_list
        )
    }
    assert registered_tools == {
        "switch_read", "locate_endpoint", "vpc_compare", "triage_port", "triage_nxos_path",
        "helper_status",
        "read_query_catalog",
        "dns_probe",
        "tcp_probe",
        "icmp_probe",
        "tls_probe",
        "ssh_read",
        "schema_read",
        "fortios_diagnostics",
        "snmp_get",
        "snmp_walk",
        "sftp_stat",
        "ftp_list",
        "config_read",
        "config_diff",
        "triage_slb",
        "triage_health",
        "triage_routing",
        "triage_vpn",
        "wifi_triage",
        "wifi_clients", "wifi_aps_live", "wifi_rogue",
        "triage_flow", "fortiswitch_overview", "firewall_policy_hits", "network_overview",
        # Registered wrappers served only with their package implementation (netops_helper.registry).
        "history_capture", "history_changes", "config_backup", "config_drift", "topology", "client_inventory",
    }

    server_engine_imports = {
        alias.asname or alias.name
        for node in server_tree.body
        if isinstance(node, ast.ImportFrom)
        and node.level == 1
        and node.module == "engine"
        for alias in node.names
    }
    assert "engine_https_get" not in server_engine_imports
    assert "engine_sftp_read_text" not in server_engine_imports

    engine_functions = {
        node.name
        for node in engine_tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert {"tls_probe", "sftp_stat"} <= engine_functions
    assert {
        "https_get",
        "sftp_read_text",
        "_read_https_snapshot",
        "_read_sftp_snapshot",
    }.isdisjoint(engine_functions)
    assert not any(
        isinstance(node, (ast.Import, ast.ImportFrom))
        and any(alias.name == "httpx" for alias in node.names)
        for node in engine_tree.body
    )

    target_auth = next(
        node
        for node in auth_tree.body
        if isinstance(node, ast.ClassDef) and node.name == "TargetAuth"
    )
    auth_members = {
        node.target.id
        for node in target_auth.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    } | {
        node.name
        for node in target_auth.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert "https_endpoints" not in auth_members
    assert "require_https_endpoint" not in auth_members


SERVER_RUNTIME_MODULES = ("fastmcp", "mcp", "icmplib")
NETWORK_EVENTS = (
    "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo",
    "socket.connect", "socket.sendto", "socket.sendmsg",
)
REFUSE_NETWORK = """
import runpy, sys
def refuse(event, arguments):
    if event in %r:
        sys.stderr.write("refused network access: %%s %%r\\n" %% (event, arguments[:2]))
        sys.stderr.flush()
        raise OSError("network access refused by the test")
sys.addaudithook(refuse)
module = sys.argv[1]
sys.argv = [module]
runpy.run_module(module, run_name="__main__", alter_sys=True)
""" % (NETWORK_EVENTS,)


def _skip(test: str, reason: str) -> None:
    if "pytest" in sys.modules:
        import pytest

        pytest.skip(reason)
    print(f"skipped {test}: {reason}")


def _project_identity(root: Path) -> tuple[str, str]:
    engine = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["netops-engine"]
    project = tomllib.loads((root.parents[1] / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return engine["name"], project["version"]




def test_every_tool_is_registered_before_the_main_guard() -> None:
    """`python -m netops_helper.server` blocks in mcp.run(); a tool defined after it never exists."""
    tree = ast.parse((Path(__file__).resolve().parents[1] / "src/netops_helper/server.py").read_text(encoding="utf-8"))
    guard = next(
        index for index, node in enumerate(tree.body)
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__"
    )
    assert guard == len(tree.body) - 1
    tools = [
        node.name for node in tree.body
        if isinstance(node, ast.FunctionDef) and any(
            isinstance(d, ast.Attribute) and isinstance(d.value, ast.Name) and d.value.id == "mcp" and d.attr == "tool"
            for d in node.decorator_list)
    ]
    assert {"switch_read", "locate_endpoint"} <= set(tools)
    assert not [node for node in tree.body[guard + 1:]]


def test_initialize_reports_the_helper_distribution() -> None:
    root = Path(__file__).resolve().parents[1]
    missing = [
        module for module in SERVER_RUNTIME_MODULES
        if importlib.util.find_spec(module) is None
    ]
    if missing:
        _skip(
            "test_initialize_reports_the_helper_distribution",
            "server runtime modules are not installed: " + ", ".join(missing),
        )
        return
    name, version = _project_identity(root)
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join(
        item for item in (
            str(root / "src"), str(root.parent / "netops-core" / "src"),
            os.environ.get("PYTHONPATH", ""),
        ) if item
    )
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    request = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "contract-test", "version": "0"},
        },
    }
    completed = subprocess.run(
        [sys.executable, "-B", "-m", "netops_helper.server"],
        input=(json.dumps(request) + "\n").encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
        cwd=root,
        timeout=120,
        check=False,
    )
    answers = []
    for line in completed.stdout.decode("utf-8", "replace").splitlines():
        try:
            answers.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    initialized = [answer for answer in answers if answer.get("id") == 1]
    assert len(initialized) == 1, completed.stderr.decode("utf-8", "replace")[-2000:]
    server_info = initialized[0]["result"]["serverInfo"]
    assert (server_info["name"], server_info["version"]) == (name, version), server_info


def test_server_start_makes_no_network_lookup_or_connection() -> None:
    root = Path(__file__).resolve().parents[1]
    missing = [
        module for module in SERVER_RUNTIME_MODULES
        if importlib.util.find_spec(module) is None
    ]
    if missing:
        reason = "server runtime modules are not installed: " + ", ".join(missing)
        assert os.environ.get("NETOPS_REQUIRE_RUNTIME_TESTS") != "1", reason
        _skip("test_server_start_makes_no_network_lookup_or_connection", reason)
        return
    request = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "start-probe", "version": "0"},
        },
    }
    with tempfile.TemporaryDirectory(prefix="netops-helper-start-") as home:
        environment = {
            key: value for key, value in os.environ.items() if not key.startswith("FASTMCP_")
        }
        environment["PYTHONPATH"] = os.pathsep.join(
            item for item in (
                str(root / "src"), str(root.parent / "netops-core" / "src"),
                os.environ.get("PYTHONPATH", ""),
            ) if item
        )
        environment.update(
            PYTHONDONTWRITEBYTECODE="1", HOME=home, XDG_DATA_HOME=os.path.join(home, "data"),
        )
        completed = subprocess.run(
            [sys.executable, "-B", "-c", REFUSE_NETWORK, "netops_helper.server"],
            input=(json.dumps(request) + "\n").encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            cwd=root,
            timeout=120,
            check=False,
        )
    log = completed.stderr.decode("utf-8", "replace")
    answers = []
    for line in completed.stdout.decode("utf-8", "replace").splitlines():
        try:
            answers.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    initialized = [answer for answer in answers if answer.get("id") == 1]
    assert len(initialized) == 1, log[-2000:]
    assert initialized[0]["result"]["serverInfo"]["name"] == "netops-helper", initialized[0]
    assert "refused network access" not in log, log[-2000:]


def test_extreme_exos_target_is_read_and_answered_as_exos(monkeypatch) -> None:
    """xt-id (a): a target configured with the former ID extreme_exos reads a real Switch Engine capture through the
    fake device transport; the scope of the target and the whole answer carry the canonical ID exos."""
    import netops_helper.engine as engine

    capture = Path(__file__).parent / "fixtures/real/exos/exosvm_33.6.1.14/vlan_summary.txt"
    text = capture.read_text()
    auth = TargetAuth.decode("device-a", _context(ssh_platform="extreme_exos", enabled_queries=["vlan_summary"]))
    assert auth.ssh_platform == "exos"
    assert auth.require_ssh_query("extreme_exos", "vlan_summary") == "exos"
    sent = []
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_verified_read", lambda auth, platform, command, *rest: sent.append(
        (platform, command)) or (0, text))
    answer = engine.ssh_read(auth, "extreme_exos", "vlan_summary", {}, 0, 48000)
    assert answer["ok"] is True and answer["platform"] == "exos"
    assert ("exos", READ_QUERIES["exos"]["vlan_summary"].command) in sent
    assert {platform for platform, _ in sent} == {"exos"}
    assert "extreme_exos" not in json.dumps(answer)


def main() -> int:
    test_snmp_usm_is_optional_for_non_snmp_tools()
    test_snmp_usm_keys_are_part_of_secret_set()
    test_equal_snmp_and_ssh_secrets_are_accepted()
    test_non_ascii_snmp_and_ssh_secrets_are_utf8()
    test_direct_snmp_accessor_rejects_malformed_material_cleanly()
    test_unsafe_snmp_usm_and_legacy_community_are_invalid()
    test_identity_types_and_top_level_fields_fail_closed()
    test_hostname_requires_dns_and_explicit_addresses_during_decode()
    test_policy_fields_are_mandatory_and_egress_shape_is_exact()
    test_range_wire_shape_and_duplicates_fail_closed()
    test_envelope_collections_are_canonical_unique_and_control_free()
    test_auth_accepts_every_platform_alias_with_a_known_query()
    test_envelope_carries_the_canonical_platform_and_either_credential_kind()
    test_ssh_key_credentials_accept_complete_private_key_headers()
    test_ssh_key_credentials_refuse_other_document_headers()
    test_ssh_key_credentials_preserve_utf8_byte_bounds()
    test_query_parameters_do_not_coerce_non_string_values()
    test_query_and_egress_capabilities_are_explicit()
    test_catalog_authority_and_platform_aliases_are_exact()
    test_ip_address_families_are_enforced_and_canonicalized()
    test_extreme_physical_port_kind_is_single_and_canonical()
    test_eos_and_junos_slot_kinds_accept_only_canonical_forms()
    test_eos_lacp_peer_slot_accepts_only_member_ethernet()
    test_public_inventory_validator_is_exact_and_fail_closed()
    test_public_query_metadata_preserves_legacy_catalog_shape()
    test_command_template_metadata_is_not_an_execution_input()
    test_import_time_catalog_invariant_rejects_invalid_corpus()
    test_vendor_lldp_commands_use_supported_local_read_queries()
    test_phase1_catalog_has_no_configuration_export()
    test_ssh_continuation_cache_uses_absolute_capture_ttl()
    test_a_continuation_without_its_snapshot_writes_no_audit_record()
    test_phase1_server_and_engine_expose_no_generic_body_reads()
    test_initialize_reports_the_helper_distribution()
    test_server_start_makes_no_network_lookup_or_connection()
    test_every_tool_is_registered_before_the_main_guard()
    import pytest

    with pytest.MonkeyPatch.context() as monkeypatch:
        test_extreme_exos_target_is_read_and_answered_as_exos(monkeypatch)
    print("engine_contract_tests=passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
