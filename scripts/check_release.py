"""Source privacy rules that release/check_source.py and release/report_gate.py load as a library."""

from __future__ import annotations

import ast
import ipaddress
import re


DOMAIN_SUFFIXES = {".cfg", ".conf", ".env", ".ini", ".json", ".md", ".txt", ".yaml", ".yml"}
TEXT_SUFFIXES = {
    "", ".cfg", ".conf", ".env", ".in", ".ini", ".json", ".lock", ".md", ".py", ".sh",
    ".toml", ".txt", ".yaml", ".yml",
}
DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
DOCUMENTATION_IPV6 = (ipaddress.ip_network("2001:db8::/32"),)
RESERVED_TLDS = frozenset(("example", "invalid", "test", "localhost"))
ALLOWED_DOMAINS = (
    "arista.com",
    "cisco.com",
    "cyclonedx.org",
    "debian.org",
    "docker.com",
    "docker.io",  # Docker Hub's public image registry
    "example.com",
    "example.net",
    "example.org",
    "extremenetworks.com",
    "fortinet.com",
    "github.com",
    # public software and documentation sites printed by devices (SSH algorithm names such as
    # chacha20-poly1305@openssh.com, the GPL notice of NX-OS) or cited as the source of a fixture
    "gnu.org",
    "juniper.net",
    "libssh.org",
    "netapp.com",
    "openssh.com",
    "opencontainers.org",
    "pypi.org",
    "python.org",
    "openssh.org",
    "readthedocs.io",
    "ruckusnetworks.com",  # vendor documentation (Unleashed CLI reference cited by fixtures and docs)
    "support.ruckuswireless.com",  # vendor security bulletins for Unleashed firmware
    "sigstore.dev",
    "zyxel.com",  # vendor documentation
)
ALLOWED_LITERALS = frozenset(
    ("33.7.1.6",
        "33.6.1.14",
        # Fabric Engine firmware, plus the ExtremeXOS and VSP versions used as identity controls.
        "9.3.1.0", "9.3.3.0", "9.4.1.0", "33.7.1.0", "4.1.0.0",
        "1.3.6.1",
        "aa:bb:cc:dd:ee:ff", "1.0.1.9", "2.0.0.6", "255.255.255.255", "31.7.3.37", "32.6.2.68",
        "5.2.1.1", "169.254.0.0", "00:00:00:00:00:00",
        # EXOS BootROM and image versions of the identity fixtures
        "1.0.1.8", "21.1.2.6", "2.2.1.3",
        # IANA well-known multicast groups printed by real devices: OSPF AllSPFRouters, PIM, VRRP,
        # Cisco-RP-Announce, Cisco-RP-Discovery and PTP (NX-OS control-plane ACLs, Junos route table)
        "224.0.0.5", "224.0.0.13", "224.0.0.18", "224.0.1.39", "224.0.1.40", "224.0.1.129",
        # the broadcast MAC, which EOS also prints as the all-ones VARP MAC mask (a constant like 00:00:00:00:00:00)
        "ff:ff:ff:ff:ff:ff",
        "239.255.255.250",  # SSDP discovery group
        # Ruckus Unleashed firmware version of the measured Admin profiles (like the EXOS versions above)
        "200.15.6.212",
        # non-contiguous IOS wildcard mask of the measured IOS XE ACL fixture (a mask, not an address)
        "0.0.0.254",)
)
# ExtremeXOS release of the measured X670G2-48x-4q, accepted only with its patch suffix. "show version" prints the
# release once more in front of it.
EXOS_PATCH_RELEASE = re.compile(r"31\.7\.1\.4(?=(?: 31\.7\.1\.4)?-patch1-56)")
# EXOS "show interfaces detail" prints the all-ones IPv6 flow key mask
ALLOWED_IPV6_LITERALS = frozenset(("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",))
# an STP bridge identifier is two priority octets plus a MAC; it is accepted when the MAC is a documentation MAC
BRIDGE_ID_PATTERN = re.compile(r"[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})")
# real EXOS output: "show process" (the Version column holds process versions, not addresses) and
# event names in log lines ("<Info:HAL.Sys.Info>" is a component path, not a domain)
EXOS_REAL_FIXTURES = re.compile(r"components/netops-helper/tests/fixtures/real/exos/[^/]+/")
EXOS_PROCESS_ROW = re.compile(r"[A-Za-z][\w.-]*[ \t]+(\d+(?:\.\d+){3})[ \t]+\d+[ \t]+[A-Z]")
EXOS_EVENT_NAME = re.compile(r"<(?:Crit|Erro|Warn|Noti|Info|Summ|Verb|Data):[A-Za-z0-9_.]+>")
# FortiOS LLDP timestamps use indexed field keys ending in .local (`updated.last.local` in 7.6, `updated.local` in
# 8.0). The key is skipped only where a device line starts: at the start of a line of the text fixture, or in a JSON
# capture after a `\n` escape or the opening quote of the output string. Its value is still checked.
FORTIOS_LLDP_FIXTURE = re.compile(
    r"components/netops-helper/tests/fixtures/real/fortinet/fortios_[^/]+/(?:lldp\.txt|captures\.json)")
FORTIOS_LLDP_LOCAL_FIELD = re.compile(
    r"(?:^|(?<=\\n)|(?<=\"))lldp\.neighbor\.[0-9]+\.(?:created|expire|updated(?:\.last)?)\.local: ")
DOCUMENTATION_MAC_PREFIX = "00:00:5e:00:53:"
# RFC 7042 2.1.2 documentation range of multicast MAC addresses (01-00-5E-90-10-00 to 01-00-5E-90-10-FF)
DOCUMENTATION_MULTICAST_MAC_PREFIX = "01:00:5e:90:10:"
# RFC 4291 2.7.1: a node joins the solicited-node group ff02::1:ffXX:XXXX of every unicast address (low 24 bits);
# accept groups whose 24-bit suffix has a zero high byte; this covers the groups derived from short fixture
# addresses such as 2001:db8::1 or fe80::12
SOLICITED_NODE = ipaddress.ip_network("ff02::1:ff00:0/104")
IPV4_PATTERN = re.compile(r"(?<![0-9A-Za-z.])([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?![0-9A-Za-z]|\.[0-9])")
IPV6_PATTERN = re.compile(r"(?<![0-9A-Za-z:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![0-9A-Za-z:]|\.[0-9])")
DOMAIN_PATTERN = re.compile(
    r"(?<![0-9A-Za-z._-])"
    r"([0-9A-Za-z](?:[0-9A-Za-z-]*[0-9A-Za-z])?(?:\.[0-9A-Za-z](?:[0-9A-Za-z-]*[0-9A-Za-z])?)+)"
    r"(?![0-9A-Za-z_-]|\.[0-9A-Za-z])"
)
FILE_SUFFIXES = frozenset(
    (
        "cfg", "conf", "gz", "html", "in", "ini", "json", "jsonl", "lock", "log", "md",
        "pem", "py", "pyc", "sh", "sig", "tar", "toml", "txt", "yaml", "yml",
    )
)
KNOWN_TLDS = frozenset(
    (
        "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "pro",
        "io", "dev", "app", "ai", "co", "cz", "sk", "de", "eu", "uk", "us", "ru",
        "local", "lan", "internal", "intranet", "arpa", "xyz", "me", "tv", "cc",
        "home", "host", "box", "corp",
        "cloud", "systems", "tools", "network", "email", "site", "online",
    )
)


PRIVATE_MARKERS = (
    re.compile(r"/workspace(?:/|$)", re.IGNORECASE),
    re.compile(r"/(?:work|out)(?:/|$)", re.IGNORECASE),
    re.compile(r"/home/[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?(?:/|$)", re.IGNORECASE),
    re.compile(r"/Users/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?(?:/|$)"),
    re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
    re.compile(r"/root/\.[a-z]", re.IGNORECASE),
    re.compile(r"~[a-z][a-z0-9._-]{1,31}/", re.IGNORECASE),
    re.compile(r"\brpi(?:[-_ ]?\d+)?[-_]?[a-z]{3,}\b", re.IGNORECASE),
    re.compile(r"\braspberry(?:\s+|[-_]+)pi\b", re.IGNORECASE),
    re.compile(r"\b(?:home|local|personal|private)[-_ ]+lab\b", re.IGNORECASE),
    re.compile(r"\bwork/(?:claude|codex)-", re.IGNORECASE),
)
MAC_PATTERN = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Za-z:])")
PEM_MARKER = re.compile(r"BEGIN[ A-Z0-9]*PRIVATE KEY")
PEM_PAYLOAD = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
PEM_WINDOW = 200
CREDENTIAL_MARKERS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bssh-(?:ed25519|rsa|dss) AAAA[0-9A-Za-z+/]{40,}"),
)


def _pem_material_errors(relative: str, text: str) -> list[str]:
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if PEM_MARKER.search(line) is None:
            continue
        for candidate in lines[index + 1:index + 1 + PEM_WINDOW]:
            if PEM_PAYLOAD.search(candidate) is not None:
                return [f"private key material in {relative}"]
    return []


def _documented_ipv4(candidate: str) -> bool | None:
    try:
        address = ipaddress.IPv4Address(candidate)
    except ValueError:
        return None
    if any(address in network for network in DOCUMENTATION_NETWORKS):
        return True
    if address.is_loopback or address.is_unspecified:
        return True
    value = int(address)
    inverted = (~value) & 0xFFFFFFFF
    return (inverted & (inverted + 1)) == 0 or (value & (value + 1)) == 0


IPV6_IDENTIFYING_GROUPS = 3


def _documented_ipv6(candidate: str) -> bool | None:
    try:
        address = ipaddress.IPv6Address(candidate)
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified:
        return True
    if any(address in network for network in DOCUMENTATION_IPV6):
        return True
    if address in SOLICITED_NODE and (int(address) & 0xFFFFFF) < 0x10000:
        return True
    groups = [
        (int(address) >> shift) & 0xFFFF for shift in range(112, -1, -16)
    ]
    return sum(1 for group in groups if group) < IPV6_IDENTIFYING_GROUPS


def _documented_domain(candidate: str) -> bool:
    lowered = candidate.lower()
    labels = lowered.split(".")
    if len(labels) < 2:
        return True
    top = labels[-1]
    if not top.isascii() or not top.isalpha():
        return True
    if top in RESERVED_TLDS:
        return True
    if top in FILE_SUFFIXES or top not in KNOWN_TLDS:
        return True
    return any(
        lowered == allowed or lowered.endswith("." + allowed) for allowed in ALLOWED_DOMAINS
    )


def _negative_diagnostic_literals(relative: str, text: str) -> set[tuple[int, int, int]]:
    if relative != "components/netops-helper/tests/test_fortios_diagnostics.py":
        return set()
    try:
        module = ast.parse(text)
    except SyntaxError:
        return set()
    accepted = set()
    multicast = str(ipaddress.IPv4Address(0xE0000001))
    for function in module.body:
        if not isinstance(function, ast.FunctionDef) or function.name != "test_invalid_request":
            continue
        if [argument.arg for argument in function.args.args] != ["kwargs"]:
            continue
        statements = [ast.unparse(statement) for statement in function.body]
        if len(statements) != 3 or statements[1] != "values.update(kwargs)":
            continue
        initial = function.body[0]
        if not isinstance(initial, ast.Assign) or len(initial.targets) != 1 or ast.unparse(initial.targets[0]) != "values":
            continue
        if not isinstance(initial.value, ast.Call) or ast.unparse(initial.value.func) != "dict" or initial.value.args:
            continue
        if statements[2] != "with pytest.raises(ValueError):\n    _diagnostics(plugin_host.host()).validate(**values)":
            continue
        for decorator in function.decorator_list:
            if not isinstance(decorator, ast.Call) or ast.unparse(decorator.func) != "pytest.mark.parametrize":
                continue
            if len(decorator.args) != 2 or not isinstance(decorator.args[0], ast.Constant) or decorator.args[0].value != "kwargs":
                continue
            cases = decorator.args[1]
            if not isinstance(cases, ast.List):
                continue
            for case in cases.elts:
                if not isinstance(case, ast.Dict) or len(case.keys) != 1:
                    continue
                key, value = case.keys[0], case.values[0]
                if isinstance(key, ast.Constant) and key.value == "address" and isinstance(value, ast.Constant) and value.value == multicast:
                    accepted.add((value.lineno, value.col_offset + 1, value.end_col_offset - 1))
    return accepted


def _exos_process_versions(relative: str, text: str) -> set[tuple[int, int, int]]:
    """(line, start, end) of the Version column of EXOS "show process" rows in a real EXOS fixture."""
    if EXOS_REAL_FIXTURES.match(relative) is None or not relative.endswith("/processes.txt"):
        return set()
    return {(number, match.start(1), match.end(1))
            for number, line in enumerate(text.splitlines(), start=1)
            for match in [EXOS_PROCESS_ROW.match(line)] if match is not None}


# These two source templates ship as public release assets. Documentation
# addresses, masks and wildcard binds are not exceptions in either copy.
RELEASE_TEMPLATES = ("env.example", "compose.yaml")
TEMPLATE_HOST = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z][A-Za-z0-9-]{1,62}(?![\w-])")
# Only documentation references in comments, never host values or URL authorities.
TEMPLATE_DOC = re.compile(r"(?<![\w./:=@-])(?:docs/)?[A-Za-z0-9_-]+-\d+(?:\.\d+)+\.md(?![\w/:-]|\.\w)")


def template_address_error(text: str) -> bool:
    for pattern in (IPV4_PATTERN, IPV6_PATTERN):
        for match in pattern.finditer(text):
            try:
                address = ipaddress.ip_address(match.group(1))
            except ValueError:
                continue
            if not address.is_loopback:
                return True
    for line in text.splitlines():
        content, marker, comment = line.partition("#")
        for match in TEMPLATE_HOST.finditer(content + marker + TEMPLATE_DOC.sub("", comment)):
            if match.group().lower() not in ("ghcr.io", "github.com", *RELEASE_TEMPLATES):
                return True
    return MAC_PATTERN.search(text) is not None


def _address_errors(relative: str, text: str, domains: bool) -> list[str]:
    if relative in RELEASE_TEMPLATES:
        return [f"{relative} holds a non-public address or host"] if template_address_error(text) else []
    errors: list[str] = []
    negative_literals = _negative_diagnostic_literals(relative, text) | _exos_process_versions(relative, text)
    exos_events = EXOS_REAL_FIXTURES.match(relative) is not None
    fortios_lldp = domains and FORTIOS_LLDP_FIXTURE.fullmatch(relative) is not None
    for number, line in enumerate(text.splitlines(), start=1):
        for match in IPV4_PATTERN.finditer(line):
            if (number, match.start(1), match.end(1)) in negative_literals:
                continue
            if match.group(1) in ALLOWED_LITERALS or EXOS_PATCH_RELEASE.match(line, match.start(1)):
                continue
            if _documented_ipv4(match.group(1)) is False:
                errors.append(
                    f"{relative}:{number} holds an address outside the RFC 5737"
                    f" documentation ranges: {match.group(1)}"
                )
        for match in IPV6_PATTERN.finditer(line):
            if match.group(1).lower() in ALLOWED_IPV6_LITERALS:
                continue
            bridge = BRIDGE_ID_PATTERN.fullmatch(match.group(1))
            if bridge is not None and bridge.group(1).lower().startswith(DOCUMENTATION_MAC_PREFIX):
                continue
            if _documented_ipv6(match.group(1)) is False:
                errors.append(
                    f"{relative}:{number} holds an IPv6 address outside 2001:db8::/32:"
                    f" {match.group(1)}"
                )
        for match in MAC_PATTERN.finditer(line):
            value = match.group(0).lower()
            if value in ALLOWED_LITERALS or value.startswith((DOCUMENTATION_MAC_PREFIX, DOCUMENTATION_MULTICAST_MAC_PREFIX)):
                continue
            errors.append(
                f"{relative}:{number} holds a MAC address: {match.group(0)}"
            )
        if exos_events:
            line = EXOS_EVENT_NAME.sub(lambda event: " " * len(event.group(0)), line)
        if fortios_lldp:
            line = FORTIOS_LLDP_LOCAL_FIELD.sub(lambda field: " " * len(field.group(0)), line)
        for match in DOMAIN_PATTERN.finditer(line) if domains else ():
            if not _documented_domain(match.group(1)):
                errors.append(
                    f"{relative}:{number} holds a domain outside the allowed"
                    f" documentation domains: {match.group(1)}"
                )
    return errors
