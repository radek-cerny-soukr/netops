import importlib.util
import ipaddress
import json
import re
from pathlib import Path

import pytest

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

SCRIPT = Path(__file__).resolve().parent / "support/anonymize_fixture.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
REAL = FIXTURES / "real"


def _load():
    spec = importlib.util.spec_from_file_location("anonymize_fixture", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


anonymize = _load()


def run(text, **options):
    engine = anonymize.Anonymizer(**options)
    return engine.text(text), engine


# The inputs below stand for raw device output, so they must be outside the documentation ranges. The source privacy
# gate refuses such literals in tracked files, therefore every one of them is synthetic and built at run time.
def _mac(*octets, sep=":"):
    return sep.join(f"{octet:02x}" for octet in octets)


def _ipv4(*octets):
    return ".".join(str(octet) for octet in octets)


def _ipv6(*groups):
    return str(ipaddress.IPv6Address(":".join(f"{group:x}" for group in groups)))


SITE = (0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F)          # a synthetic locally administered unicast MAC
OTHER = (0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x60)
SITE_MAC = _mac(*SITE)
SITE_HEX = SITE_MAC.replace(":", "")
SITE_DOT = ".".join(SITE_HEX[i:i + 4] for i in range(0, 12, 4))
LAN = (172, 31, 133)                                # a synthetic private /24
WELL_KNOWN = " ".join((_mac(0x01, 0x80, 0xC2, 0, 0, 0x0E), _mac(*[0xFF] * 6), _mac(*[0] * 6),
                       _mac(0x01, 0x00, 0x5E, 0, 0, 0xFB), _mac(0x00, 0xE0, 0x2B, 0, 0, 0)))
GLOBAL6 = _ipv6(0x2A00, 0x1234, 0x5678, 1, 0, 0, 0, 7)
LINK6 = _ipv6(0xFE80, 0, 0, 0, 0x0819, 0x2CFF, 0xFE3D, 0x4E5F)


def test_mac_spellings_map_consistently_and_keep_their_format():
    text = (f"{SITE_MAC} {_mac(*SITE, sep='-').upper()} {SITE_DOT} {SITE_HEX.upper()}\n"
            f"{SITE_MAC.upper()} {_mac(*OTHER)}\n")
    result, _ = run(text)
    first = result.split()
    assert first[0] == "00:00:5e:00:53:01"
    assert first[1] == "00-00-5E-00-53-01"
    assert first[2] == "0000.5e00.5301"
    assert first[4] == "00:00:5E:00:53:01"            # same address, original upper case
    assert first[5] == "00:00:5e:00:53:02"
    assert SITE_HEX not in result.lower().replace(":", "").replace("-", "").replace(".", "")


def test_mac_derived_linux_link_name_is_mapped_like_its_mac():
    # systemd names a link `enx<MAC hex>`; the name must not keep the real address (seen in a Debian capture).
    result, _ = run(f"    link/ether {SITE_MAC}\n    altname enx{SITE_HEX}\n")
    assert result == "    link/ether 00:00:5e:00:53:01\n    altname enx00005e005301\n"
    assert anonymize.Anonymizer().residual(f"altname enx{SITE_HEX}\n") == [f"mac-derived name enx{SITE_HEX}"]
    assert anonymize.Anonymizer().residual("altname enx00005e005301 enp0s18\n") == []


def test_zoneflex_wlanlist_keeps_bssids_distinct_and_columns_aligned():
    header = "name          status   type   wlanID   radioID  bssid             ssid"
    bssids = [SITE_MAC, _mac(*OTHER), SITE_MAC, _mac(*[0] * 6)]
    rows = [f"wlan{i}         up       AP     wlan{i}    0        {bssid} ssid01" for i, bssid in enumerate(bssids)]
    text = "get wlanlist\n" + "\n".join([header, *rows, "OK", "\r\x1b[Jrkscli: "])
    clean, engine = run(text)
    assert clean == run(text)[0]
    assert engine.residual(clean) == []
    lines = clean.split("\n")
    assert lines[:2] == ["get wlanlist", header]
    assert lines[-2:] == ["OK", "\r\x1b[Jrkscli: "]
    expected = ["00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:01", bssids[-1]]
    for row, bssid, original in zip(lines[2:-2], expected, rows, strict=True):
        assert row[header.index("bssid"):].split() == [bssid, "ssid01"]
        assert row.index("ssid01") == original.index("ssid01")
    read_ssid = "get ssid wlan8\nwlan8 SSID: ssid10\nOK\n\r\x1b[Jrkscli: "
    assert engine.text(read_ssid) == read_ssid


def test_zoneflex_snmp_masks_only_private_fields_without_changing_the_version():
    text = (
        "get snmp\r\n"
        "SNMP   enable            : enabled\r\n"
        "SNMP   version           : v2c\r\n"
        "SNMPv2 ro community      : a\r\n"
        "SNMPv2 rw community      : example value\r\n"
        " SNMPv2 sys contact      : Example Name <example@example.com>\r\n"
        "SNMPv2 sys location      : Example building : floor example\r\n"
        "SNMPv2 trap enable       : disabled\r\n"
        "OK\r\n\r\x1b[Jrkscli: "
    )
    clean, engine = run(text)
    expected = text.replace(": a\r\n", ": [REDACTED]\r\n")
    for value in ("example value", "Example Name <example@example.com>", "Example building : floor example"):
        expected = expected.replace(value, "[REDACTED]")
    assert clean == expected == engine.text(clean)


def test_zoneflex_ntp_names_are_replaced_and_numeric_servers_still_use_the_ip_mapping():
    raw_ip = _ipv4(*LAN, 12)
    text = f"Active NTP Server : clock.example.net.\nBackup NTP Server : {raw_ip}\n"
    clean, _ = run(text)
    assert clean == "Active NTP Server : host01.example.\nBackup NTP Server : 192.0.2.12\n"
    assert run(clean)[0] == clean


def test_group_and_well_known_addresses_are_kept():
    text = WELL_KNOWN + "\n"
    assert run(text)[0] == text


def test_bridge_id_keeps_priority_and_maps_the_mac_like_the_system_mac():
    text = f"System MAC: {SITE_MAC}\nBridgeID: 80:00:{SITE_MAC}\nRegion: {SITE_HEX} id 8000{SITE_HEX}\n"
    result, _ = run(text)
    assert "System MAC: 00:00:5e:00:53:01" in result
    assert "BridgeID: 80:00:00:00:5e:00:53:01" in result
    assert "Region: 00005e005301 id 800000005e005301" in result


def test_ipv4_keeps_subnet_relations_and_host_octet():
    text = f"gw {_ipv4(*LAN, 1)} host {_ipv4(*LAN, 111)} other {_ipv4(10, 9, 8, 7)} net {_ipv4(*LAN, 0)}/24\n"
    result, _ = run(text)
    addresses = re.findall(r"\d+\.\d+\.\d+\.\d+", result)
    assert addresses[0].endswith(".1") and addresses[1].endswith(".111") and addresses[3].endswith(".0")
    assert addresses[0].rsplit(".", 1)[0] == addresses[1].rsplit(".", 1)[0] == addresses[3].rsplit(".", 1)[0]
    assert addresses[2].rsplit(".", 1)[0] != addresses[0].rsplit(".", 1)[0]
    assert addresses[0].startswith("192.0.2.")
    assert all(any(ipaddress.ip_address(a) in ipaddress.ip_network(net + ".0/24") for net in anonymize.DOC_NETS)
               for a in addresses)


def test_masks_loopback_multicast_and_versions_stay():
    text = ("mask 255.255.255.0 wildcard 0.0.0.255 any 0.0.0.0 lo 127.0.0.1 grp 224.0.0.5 bcast 255.255.255.255\n"
            "Primary ver:      33.7.1.6\nImage : ExtremeXOS version 33.7.1.6 33.7.1.6-patch1-11\nBootROM : Default 1.0.1.9  Alternate 1.0.1.9\n")
    assert run(text)[0] == text


def test_ipv6_maps_into_documentation_space_and_keeps_multicast():
    text = f"{GLOBAL6} {LINK6} ff02::1 ::1 {GLOBAL6}\n"
    result, _ = run(text)
    mapped = result.split()
    assert mapped[0].startswith("2001:db8:") and mapped[0] == mapped[4]
    assert mapped[1].startswith("fe80::") and "819" not in mapped[1]
    assert mapped[2:4] == ["ff02::1", "::1"]


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_ipv6_never_maps_two_addresses_to_one(order):
    addresses = [_ipv6(0x2001, 0x4860, 1, 0, 0, 0, 0x1234, 0x5678), _ipv6(0x2001, 0x4860, 1, 0, 0, 0, 0, 0x10)]
    result, _ = run(" ".join(addresses[i] for i in order) + "\n")
    mapped = result.split()
    assert len(set(mapped)) == 2 and all(item.startswith("2001:db8:1::") for item in mapped)
    # the short host part is kept whenever it is free: only the colliding one moves
    assert result.split()[order.index(1)] != result.split()[order.index(0)]


def test_ipv6_many_addresses_in_one_prefix_stay_distinct():
    addresses = ([_ipv6(0x2001, 0x4860, 1, 0, 0, 0, 0, n) for n in range(0x8, 0x40)]
                 + [_ipv6(0x2001, 0x4860, 1, 0, 0, 0, n, n) for n in range(1, 40)])
    mapped = run(" ".join(addresses) + "\n")[0].split()
    assert len(set(mapped)) == len(addresses)


def test_loading_a_map_that_merges_two_addresses_is_refused():
    net = str(int(ipaddress.IPv6Address(_ipv6(0x2001, 0x4860, 1, 0, 0, 0, 0, 0))) >> 64)
    ten, ninety_nine = _ipv6(0x2001, 0x4860, 1, 0, 0, 0, 0, 0x10), _ipv6(0x2001, 0x4860, 1, 0, 0, 0, 0, 0x99)
    engine = anonymize.Anonymizer()
    engine.load({"ipv6net": {net: 1}, "ipv6": {ten: 0x10}})
    broken = anonymize.Anonymizer()
    with pytest.raises(ValueError):
        broken.load({"ipv6net": {net: 1}, "ipv6": {ten: 0x10, _ipv6(0x2001, 0x4860, 1, 0, 0, 0, 0x1234, 0x5678): 0x10}})
    follow, _ = (engine.text(f"{ten} {ninety_nine}\n"), None)
    assert follow.split() == ["2001:db8:1::10", "2001:db8:1::99"]


def test_mapping_is_deterministic_and_can_be_reloaded():
    text = f"a {_ipv4(*LAN, 5)} b {SITE_MAC} c {_ipv6(0xFE80, 0, 0, 0, 1, 2, 3, 4)}\n"
    one, engine = run(text)
    assert run(text)[0] == one
    again = anonymize.Anonymizer()
    again.load(engine.dump())
    assert again.text(text) == one


def test_column_alignment_is_kept_when_the_replacement_has_another_length():
    text = (f"{_ipv4(*LAN, 111)}  /24   up\n"
            f"{_ipv4(*LAN, 1)}    /24   up\n"
            f"{_mac(*OTHER)}   x\n")
    result, _ = run(text)
    rows = result.splitlines()
    assert rows[0].index("/24") == rows[1].index("/24") == text.splitlines()[0].index("/24")
    assert rows[2].endswith("x")
    line = f"Name: {_ipv4(10, 177, 133, 111)}          next\n"
    long_to_short, _ = run(line)
    assert long_to_short.index("next") == line.index("next")


def test_names_serials_ssids_users_and_descriptions():
    text = ("SysName:          SW-Core-7\nSysLocation:      Rack-B\nChassis : 800614-00-22 2135N-41490 Rev 22\n"
            "SSID: LabNet\nlink to switch SW-Core-7 port 3 desc Printer-R2\n")
    result, engine = run(text, descriptions=["Printer-R2"], users=[])
    assert "SW-Core-7" not in result and "Rack-B" not in result and "2135N-41490" not in result
    assert "LabNet" not in result and "Printer-R2" not in result
    assert re.search(r"SysName:\s+host01\b", result)
    assert "800614-00-22" in result                    # part number is not an identifier
    assert re.search(r"\d{4}S-\d{5}", result)          # serial keeps its shape and length
    assert len(re.search(r"Chassis : \S+ (\S+)", result)[1]) == len("2135N-41490")
    assert not engine.residual(result)


def test_fortios_serial_number_label_with_hyphen(tmp_path):
    # FortiOS "get system status" spells the label "Serial-Number"; built at run time like the other site values.
    serial = "FGT60F" + "TK" + "23094321"
    text = f"Version: FortiGate-60F v7.6.8,build3600,250101 (GA.M)\nSerial-Number: {serial}\nBIOS version: 05000016\n"
    result, engine = run(text)
    assert serial not in result
    assert re.search(r"^Serial-Number: SSS00SSS\d{8}$", result, re.M), result
    assert not engine.residual(result)
    # The command line check: the anonymised copy no longer holds the serial, and the explicit
    # literal check still reports a raw copy that kept it.
    source = tmp_path / "raw" / "status.txt"
    source.parent.mkdir()
    source.write_text(text)
    assert anonymize.main([str(source), "--out", str(tmp_path / "out"), "--check"]) == 0
    assert serial not in (tmp_path / "out" / "status.txt").read_text()
    assert anonymize.Anonymizer(serials=[serial]).residual(text) == [f"serial {serial}"]


def test_explicit_serial_glued_after_a_hyphen_is_replaced_and_checked():
    # FortiOS 8.0.2 "wlac -c wtp" prints "WTP vd : root, 0-<serial>"; built at run time like the other site values.
    serial = "FP231K" + "5N" + "26990001"
    text = f"WTP vd               : root, 0-{serial}    MP00\n    name             : \n"
    assert anonymize.Anonymizer(serials=[serial]).residual(text) == [f"serial {serial}"]
    engine = anonymize.Anonymizer(serials=[serial])
    engine.prime(text)
    result = engine.text(text)
    assert serial not in result and "root, 0-" in result
    assert not engine.residual(result)
    # Names keep the hyphen boundary: a host name inside a longer hyphenated word is not cut.
    assert anonymize.Anonymizer(names=["core"]).residual("uplink lab-core\n") == []


def test_truncated_display_strings_are_mapped_consistently():
    text = "Uplink-S>VR-Default E A\n3 Uplink-SWB x\n"
    result, _ = run(text, descriptions=["Uplink-SWB"])
    first, second = result.splitlines()
    assert first.startswith("port-des>VR-Default") and "Uplink" not in result
    assert second.split()[1].startswith("port-des")


def test_host_name_equal_to_the_model_is_replaced_but_the_model_stays():
    text = ("SysName:          X440G2-12p-10G4\nSystem Type:      X440G2-12p-10G4\n"
            "Port    Chassis ID         Port ID            TTL     Age     System Name\n"
            "=====================================================================\n"
            "13      00:00:5E:00:53:02  13                 120     7       X440G2-12p-10G4\n"
            "=====================================================================\n"
            "    - System Name: \"X440G2-12p-10G4\"\n"
            "    - System Description: \"ExtremeXOS (X440G2-12p-10G4) version 33.7.1.6\"\n"
            "* X440G2-12p-10G4.7 # show switch\nX440G2-12p-10G4.8 # \n")
    result, engine = run(text)
    assert re.search(r"SysName:\s+host01\n", result) and re.search(r"System Type:\s+X440G2-12p-10G4\n", result)
    assert re.search(r"120     7       host01\n", result) and '- System Name: "host01"' in result
    assert "ExtremeXOS (X440G2-12p-10G4) version" in result
    assert "* host01.7 # show switch" in result and "\nhost01.8 # " in result
    assert not engine.residual(result)
    assert any(item.startswith("SysName ") for item in engine.residual("SysName: X440G2-12p-10G4\nSystem Type: X440G2-12p-10G4\n"))


def test_lldp_hex_dump_bytes_are_blanked():
    text = "    - Unknown organizational specific TLV: Length=4 bytes, OUI=00A0C5\n      HEX Dump [000]: 00 A0 C5 02 0A 47 53 31\n"
    result, _ = run(text)
    assert "HEX Dump [000]: 00 00 00 00 00 00 00 00" in result
    assert "OUI=00A0C5" in result


def test_residual_reports_what_is_left():
    engine = anonymize.Anonymizer(names=["secret-host"])
    assert engine.residual(f"host secret-host at {SITE_MAC} and {_ipv4(*LAN, 5)}") == [
        f"mac {SITE_MAC}", f"ipv4 {_ipv4(*LAN, 5)}", "name secret-host"]
    assert engine.residual("00:00:5e:00:53:01 192.0.2.5 2001:db8::1") == []


@pytest.mark.parametrize("text,kind", [
    (f"addr {_ipv6(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)} up", "ipv6"),
    (f"addr {GLOBAL6}", "ipv6"),
    (f"lladdr {LINK6}", "ipv6"),
    (f"BridgeID: 80:00:{SITE_MAC}", "bridge id"),
    (f"Region: {SITE_HEX} id", "bare mac"),
    (f"Region: 8000{SITE_HEX} id", "bare mac"),
    (f"neighbor {SITE_DOT}", "mac"),
    (f"neighbor {_mac(*SITE, sep='-').upper()}", "mac"),
    (f"former fallback {_ipv4(198, 18, 0, 5)}", "ipv4"),
    (f"old placeholder {_mac(0x02, 0x00, 0x5E, 0, 0, 1)}", "mac"),
    ("SysName:          anything-real", "SysName"),
    ('    - System Name: "anything-real"', "System Name"),
    ("anything-real.3 # show switch", "prompt"),
    ("Cisco IOS Software, Version 15.9\nprivate-router uptime is 5 days", "IOS hostname"),
    ("Device ID: private-router", "Device ID"),
    ("Device ID: private-router(SYNTHETIC)", "Device ID"),
    ("Hostname: private-router", "Hostname"),
    ("FQDN: private-router.example", "FQDN"),
])
def test_residual_finds_real_identifiers_in_every_spelling(text, kind):
    found = anonymize.Anonymizer().residual(text + "\n")
    assert found and found[0].startswith(kind), found


@pytest.mark.parametrize("text", [
    "addr 2001:db8:1::10 fe80::10 ff02::1 ::1 :: 2001:DB8::ABCD",
    f"BridgeID: 80:00:00:00:5e:00:53:01 Region: 00005e005301 id 800000005e005301 {_mac(0x01, 0x80, 0xC2, 0, 0, 0x0E)}",
    "SysName:          host01\nSysLocation:      None\n    - System Name: \"host02\"\nhost03.7 # show switch\n",
    "22:50:57.50 version 33.7.1.6 mask 255.255.255.0 gw 192.0.2.1 198.51.100.7 203.0.113.9",
    "host01 uptime is 5 days\nDevice ID: host02(SYNTHETIC)\nHostname: host03\nFQDN: host03\n",
    "Kernel uptime is 0 day(s), 2 hour(s), 40 minute(s), 53 second(s)\nntp uptime is 107500 (1/100 of seconds), resolution is 4000\n",
])
def test_residual_accepts_documentation_ranges_placeholders_and_constants(text):
    assert anonymize.Anonymizer().residual(text + "\n") == []


def test_command_line_writes_copies_and_checks(tmp_path):
    source = tmp_path / "raw" / "arp.txt"
    source.parent.mkdir()
    source.write_text(f"{_ipv4(*LAN, 7)}     {SITE_MAC}  NO\n")
    mapping = tmp_path / "map.json"
    assert anonymize.main([str(source), "--out", str(tmp_path / "out"), "--map", str(mapping), "--check"]) == 0
    assert (tmp_path / "out" / "arp.txt").read_text().startswith("192.0.2.7")
    assert mapping.stat().st_mode & 0o077 == 0


def _parity_metadata(field, value):
    """Only the reference fields checked by the parity tests have these non-device meanings."""
    match field:
        # A bridge ID also has 16 hex digits. Only generated digest slots may hide one.
        case ("k_parity", "engine_events.json", "page_text", str(key)):
            if not re.fullmatch(r"(?:plain|whole_lines|record_lines)\|[0-9]+\|[0-9]+\|[0-9]+", key):
                return False
        case ("k_parity", "engine_events.json", "schema_reports", int(), "pages", str(key)):
            if not re.fullmatch(r"[0-9]+\|[0-9]+", key):
                return False
        case ("k_parity", "tables_parse.json", "cases", int(), 3 | 4):
            pass
        case ("k_parity", "wifi_schema.json", "wifi", scenario, "outcome", "message"):
            # The pinned validator describes the required input format, never the supplied address.
            example = _mac(0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff)
            if scenario in ("clients_bad_mac", "rogue_bad_mac"):
                return value == f"invalid_argument: MAC must be lower-case {example}"
            return (scenario in ("triage_bad_ip", "triage_bad_mac", "triage_no_selector", "triage_two_selectors")
                    and value == f"invalid_argument: exactly one of mac (lower-case {example}), "
                                 "ip (IPv4) or name (hostname) is required")
        case ("k_parity", "read_policy.json", "normalize", _, 0, "v"):
            return value == b"fortinet".hex()  # a bytes input to the platform type check
        case ("k_parity", "transport_lanes.json", "pacing", _, "saved"):
            return value == "4057c00000000000"  # packed 95.0 in the pacing cases
        case ("k_parity", "engine_events.json", "audit_fields", _, "arguments", "address"):
            return value == "0" + _ipv4(1, 2, 3, 4)  # deliberately malformed probe target
        case _:
            return False
    return re.fullmatch(r"[0-9a-f]{16}", value) is not None  # digest(result)[:16]


def _json_strings(value, field):
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _json_strings(item, (*field, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _json_strings(item, (*field, index))
    elif isinstance(value, str) and not _parity_metadata(field, value):
        yield value


def _fixture_text(path, root):
    """CLI text of a fixture; a JSON fixture contributes its decoded strings (escaped line feeds hide addresses)."""
    text = path.read_text(errors="replace")
    if path.suffix == ".json":
        try:
            strings = _json_strings(json.loads(text), path.relative_to(root).parts)
            return "\n".join(item for item in strings if not _VENDOR_GUID_URL.fullmatch(item))
        except ValueError:
            return text
    return text


def _fixture_residuals(root):
    leftovers = []
    for path in sorted(path for path in root.rglob("*") if path.is_file()):
        text = path.read_text(errors="replace")
        leftovers += [f"{path.relative_to(root)}: {kind}" for kind in anonymize.Anonymizer.credential_markers(text)]
    for directory in sorted({path.parent for path in root.rglob("*") if path.suffix in (".txt", ".json")}):
        texts = {path: _fixture_text(path, root) for path in sorted(directory.iterdir()) if path.suffix in (".txt", ".json")}
        engine = anonymize.Anonymizer()
        for text in texts.values():
            engine.prime(text)
        for path, text in texts.items():
            extra_names = FABRIC_SYNTHETIC_NAMES if path.relative_to(root).parts[0] == "fabric_engine" else frozenset()
            leftovers += [f"{path.relative_to(root)}: {item}" for item in engine.residual(text)
                          if not _synthetic_name(item, extra_names)]
    return leftovers


# Host names of the vendor documentation and synthetic fixtures (docs/, tables/, identity/) and the serial-shaped
# placeholders of the anonymised FortiGate captures. They name no site; each is listed so that any other name fails.
SYNTHETIC_NAMES = frozenset((
    "leaf2", "core-sw", "SEP00005E0053B0.example.net", "phone-1", "lab-ios", "lab-xe", "lab-isr", "lab-ios-router",
    "lab-mx480", "lab-junos", "lab-els", "lab-vc", "FGTEXAMPLE0000000", "FGTEXAMPLE0001111", "FGTEXAMPLE0002222",
    "S224EP0000000001", "S224EP0000000003"))
NAME_FINDINGS = ("name ", "SysName ", "System Name ", "Hostname ", "IOS hostname ", "Device ID ", "FQDN ", "prompt ")
# Anonymized Fabric Engine names recorded in fixtures/fabric_engine/PROVENANCE.md.
FABRIC_SYNTHETIC_NAMES = frozenset(("node-1", "node-2", "node-3", "switch-b", "switch-hw"))
_VENDOR_GUID_URL = re.compile(
    r"https://documentation\.extremenetworks\.com/FABRICENGINE/SW/902/FabricEngineUserGuide/"
    r"GUID-[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\.shtml"
)


def _synthetic_name(item, extra_names=frozenset()):
    return item.startswith(NAME_FINDINGS) and item.rsplit(" ", 1)[-1] in SYNTHETIC_NAMES | extra_names


@pytest.mark.parametrize("text,kind", [
    ("$6$test$0123456789", "credential:crypt"),
    ("$1$test$0123456789", "credential:crypt"),
    ("username demo secret 5 X", "credential:username-secret"),
    ("username demo secret 9 X", "credential:username-secret"),
    (f"{_PEM_BEGIN} OPENSSH PRIVATE KEY-----", "credential:private-key"),
    (f"{_PEM_BEGIN} RSA PRIVATE KEY-----", "credential:private-key"),
    (f"{_PEM_BEGIN} EC PRIVATE KEY-----", "credential:private-key"),
    (f"{_PEM_BEGIN} PRIVATE KEY-----", "credential:private-key"),
    (f"{_PEM_BEGIN} ENCRYPTED PRIVATE KEY-----", "credential:private-key"),
], ids=["sha512", "md5", "ios-type5", "ios-type9", "openssh", "rsa", "ec", "pkcs8", "encrypted-pkcs8"])
@pytest.mark.parametrize("filename", ["capture.txt", "index.json", "nested/capture.bin"])
def test_every_forbidden_credential_type_fails_the_fixture_guard_without_disclosing_values(tmp_path, text, kind, filename):
    source = tmp_path / filename
    source.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"output": text}).encode() if source.suffix == ".json" else b"\xff\n" + text.encode() + b"\n"
    source.write_bytes(payload)
    assert anonymize.Anonymizer().residual(text) == [kind]
    findings = _fixture_residuals(tmp_path)
    assert findings and all(item == f"{filename}: {kind}" for item in findings)
    assert text not in " ".join(findings)


def test_wifi_format_example_does_not_exempt_an_actual_address():
    field = ("k_parity", "wifi_schema.json", "wifi", "clients_bad_mac", "outcome", "message")
    assert list(_json_strings(f"invalid_argument: MAC must be lower-case {SITE_MAC}", field))
    assert list(_json_strings("invalid_argument: MAC must be lower-case " + _mac(170, 187, 204, 221, 238, 255),
                              (*field[:-1], "output")))


def test_committed_fixtures_hold_no_site_identifiers():
    """Every committed fixture, not only the real captures: credential markers in every file; MAC/IP and host-name
    fields in CLI text and in the strings of JSON fixtures. Reports contain only file names and finding types for
    credentials, never their values."""
    assert REAL.is_dir() and (FIXTURES / "fortios_80f_802_routing_arp.txt").is_file()
    leftovers = _fixture_residuals(FIXTURES)
    assert leftovers == []


def test_the_fixture_check_reads_json_strings_and_only_listed_synthetic_names_pass(tmp_path):
    (tmp_path / "capture.json").write_text(json.dumps({"output": "Address\n" + _ipv4(*LAN, 9) + "  NO\n"}))
    (tmp_path / "status.txt").write_text("Hostname: leaf2\nHostname: branch-office-7\n")
    findings = _fixture_residuals(tmp_path)
    assert f"capture.json: ipv4 {_ipv4(*LAN, 9)}" in findings
    assert any(item.startswith("status.txt: ") and item.endswith("branch-office-7") for item in findings)
    assert not any(item.endswith(" leaf2") for item in findings)


def test_only_the_encoded_platform_is_exempt_in_normalization_inputs(tmp_path):
    folder = tmp_path / "k_parity"
    folder.mkdir()
    platform = b"fortinet".hex()
    sample = {"normalize": [[{"$": "bytes", "v": value}] for value in (platform, SITE_HEX)],
              "output": platform}
    (folder / "read_policy.json").write_text(json.dumps(sample))
    findings = _fixture_residuals(tmp_path)
    assert sum(item.endswith("bare mac " + platform) for item in findings) == 1
    assert any(item.endswith("bare mac " + SITE_HEX) for item in findings)


def test_parity_metadata_does_not_hide_identifiers_elsewhere(tmp_path):
    folder = tmp_path / "k_parity"
    folder.mkdir()
    bridge = "8000" + SITE_HEX
    address = _ipv4(*LAN, 9)
    sample = {"page_text": {"plain|0|0|1000": bridge, "invalid": SITE_MAC}, "output": bridge,
              "audit_fields": [{"arguments": {"address": address}}]}
    (folder / "engine_events.json").write_text(json.dumps(sample))
    findings = _fixture_residuals(tmp_path)
    assert not _parity_metadata(("k_parity", "engine_events.json", "page_text", "digest"), bridge)
    assert sum(item.endswith("bare mac " + bridge) for item in findings) == 1
    assert any(item.endswith("mac " + SITE_MAC) for item in findings)
    assert any(item.endswith("ipv4 " + address) for item in findings)


@pytest.mark.parametrize('profile,directory,query', [
    ('cisco_nxos', 'nexus9300v_9.3.12', 'version'),
    ('cisco_xe', 'iolxe_17.18.2', 'ntp_status'),
])
def test_system_uptime_subject_is_not_a_hostname(profile, directory, query):
    text = (REAL / profile / directory / (query + '.txt')).read_text()
    engine = anonymize.Anonymizer()
    assert engine.residual(text) == []
    assert list(engine._ios_hostnames(text)) == []
    assert engine.text(text) == text


@pytest.mark.parametrize('banner', ['Cisco IOS Software, Version 15.9',
                                   'Cisco IOS Software [IOSXE], Version 17.18.2',
                                   'Cisco IOS XE Software, Version 17.12'])
@pytest.mark.parametrize('hostname', ['private-router', 'Kernel', 'ntp'])
def test_ios_identity_hostname_is_detected_and_anonymized(banner, hostname):
    text = banner + '\n' + hostname + ' uptime is 5 days\n'
    engine = anonymize.Anonymizer()
    assert engine.residual(text) == ['IOS hostname ' + hostname]
    clean = engine.text(text)
    assert re.search(r'(?m)^host01[ \t]+uptime is 5 days$', clean)
    assert engine.residual(clean) == []


def test_address_with_port_is_mapped_like_the_plain_address_and_keeps_the_port():
    host, peer = _ipv4(*LAN, 36), _ipv4(*LAN, 1)
    text = (f"Local Address           Foreign Address         State\n"
            f"{host}.22      {peer}.51234      ESTAB\n"
            f"ip {host} gw {peer}\n"
            f"show-tcp-{host}.22.txt\n")
    result, engine = run(text)
    lines = result.splitlines()
    assert lines[1].split()[:2] == ["192.0.2.36.22", "192.0.2.1.51234"]
    assert lines[2].split() == ["ip", "192.0.2.36", "gw", "192.0.2.1"]
    assert lines[3] == "show-tcp-192.0.2.36.22.txt"
    assert engine.residual(result) == []
    assert "172.31" not in result


def test_residual_still_finds_an_address_with_port():
    engine = anonymize.Anonymizer()
    assert engine.residual(f"{_ipv4(*LAN, 36)}.22 ESTAB\n") == [f"ipv4 {_ipv4(*LAN, 36)}"]
    assert engine.residual("192.0.2.36.22 ESTAB\n") == []


def test_version_with_five_numbers_is_not_an_address_with_port():
    result, _ = run("Version 15.2.4.7.1 running\n")
    assert result == "Version 15.2.4.7.1 running\n"


LLDP_HEADER = "Device ID           Local Intf     Hold-time  Capability      Port ID\n"


def test_lldp_neighbors_device_id_keeps_the_column_width_and_does_not_touch_the_port():
    full = "a" * 20
    short = "sw-lab-b"
    text = (LLDP_HEADER + f"{full}Gi0/1          120        B,R             Gi0/2\n"
            f"{short}            Gi0/2          120        B,R             Gi0/3\n\nTotal entries displayed: 2\n")
    result, engine = run(text)
    rows = result.splitlines()
    assert rows[1] == "host01".ljust(20) + "Gi0/1          120        B,R             Gi0/2"
    assert rows[2] == "host02".ljust(20) + "Gi0/2          120        B,R             Gi0/3"
    assert rows[1].index("Gi0/1") == rows[0].index("Local Intf")
    assert full not in result and short not in result
    assert engine.residual(result) == []


def test_lldp_neighbors_mac_device_id_matches_the_detail_and_keeps_the_width():
    summary = LLDP_HEADER + f"{SITE_DOT}      Gi0/1          120        W               Gi0/2\n\nTotal entries displayed: 1\n"
    detail = f"Chassis id: {SITE_DOT}\n"
    result, engine = run(summary + detail)
    rows = result.splitlines()
    cell = rows[1][:rows[0].index("Local Intf")].strip()
    assert re.fullmatch(r"[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}", cell) and cell.startswith("0000.5e00.53")
    assert rows[-1] == f"Chassis id: {cell}"
    assert rows[1].index("Gi0/1") == rows[0].index("Local Intf")
    assert "host" not in result and engine.residual(result) == []


def test_fixed_width_fit_keeps_width_or_a_separating_space():
    old, new = "abc", "198.51.100.77"
    assert anonymize._fit(old, new, "Gi0/1") == (new + " ", 0)
    assert anonymize._fit(new, old, "Gi0/1") == (old.ljust(len(new)), 0)
    assert anonymize._fit(old, new, ":22") == (new, 0)


def test_wrapped_version_value_is_not_an_address_with_port():
    text = "                           sion: 200.15.6.212.27\n"
    result, engine = run(text)
    assert result == text and engine.residual(result) == []
