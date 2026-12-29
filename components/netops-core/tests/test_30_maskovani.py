"""Synthetic public texts at the Core, Helper and Admin disclosure boundaries."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import import_module
import sys

import pytest


ENTRIES = {
    "stream_ios": "netops_core.plugins.cs.read.config_cisco_ios",
    "stream_nxos": "netops_core.plugins.cs.read.hcfg",
    "stream_eos": "netops_core.plugins.ar.read.hcfg",
    "bind": "netops_helper.config_indented",
    "bootstrap": "netops.bootstrap",
    "admin_host": "netops_admin.plugin_host",
    "compare": "netops_helper.configuration",
    "formats": "netops_core.formats",
    "log": "netops_helper.sanitize",
    "strict": "netops_core.disclosure_strict",
}


def _entry(name):
    return import_module(ENTRIES[name])


def _masker_modules():
    from netops_core.disclosure import secret_syntax_indented
    from netops_core.plugins.cs.disclosure import secret_syntax_cisco

    return secret_syntax_indented, secret_syntax_cisco


PLATFORMS = {"ios": "cisco_ios", "xe": "cisco_xe", "nxos": "cisco_nxos", "eos": "arista_eos"}
PUBLIC = "EdgeProbe"
IOS_HEADER = "Building configuration...\nCurrent configuration : 0 bytes\n"
NX_HEADER = "!Command: show running-config\n"
PEM = "-----BEGIN" + " PRIVATE KEY-----\n{secret}\n  {secret}\n-----END PRIVATE KEY-----"
MACRO = "macro name ACCESS\n switchport access vlan 317\n username observer password 7 {secret}\n@"
CERT = "crypto pki certificate chain PublicCA\n certificate ca 01\n  {payload}\n  quit"


@dataclass(frozen=True)
class Case:
    system: str
    mode: str
    group: str
    name: str
    body: str

    @property
    def dialect(self):
        return "ios" if self.system == "xe" else self.system

    @property
    def platform(self):
        return PLATFORMS[self.system]

    @property
    def indent(self):
        return {"ios": " ", "nxos": "  ", "eos": "   "}[self.dialect]

    @property
    def train(self):
        return "17.8" if self.system == "xe" else "15.7"

    @property
    def case_id(self):
        return ".".join((self.system, self.mode, self.group, self.name))


def _original_forms(system):
    yield "enable", "enable secret 9 {secret}"
    for keyword in ("secret", "password"):
        for storage in (0, 5, 7, 8, 9):
            suffix = " role network-admin" if system == "nxos" and keyword == "password" else ""
            yield f"{keyword}-{storage}", f"username observer {keyword} {storage} {{secret}}" + suffix
    yield "community", "snmp-server community {secret} " + ("group network-operator" if system == "nxos" else "RO 42")
    user = {
        "nxos": "network-admin auth sha {secret} priv aes-128 {secret} localizedkey",
        "eos": "Ops v3 localized 8000000201 auth sha256 {secret} priv aes256 {secret}",
        "xe": "Ops v3 auth sha-2 256 {secret} priv aes 256 {secret}",
    }.get(system, "Ops v3 auth sha {secret} priv aes 256 {secret}")
    yield "snmp-user", "snmp-server user observer " + user
    yield "tacacs", "tacacs-server key 7 {secret}"
    yield "radius", "radius-server host 192.0.2.81 auth-port 1812 key 7 {secret}"
    yield "ospf", " ip ospf message-digest-key 14 md5 7 {secret}"
    yield "bgp", " neighbor 192.0.2.82 password 7 {secret}"
    yield "hsrp", " standby 12 authentication md5 key-string 7 {secret} timeout 30"
    yield "chain", "key chain Links\n key 31\n  key-string 7 {secret}"
    yield "ike", "crypto isakmp key {secret} address 192.0.2.83"
    yield "pem", PEM
    yield "free", " description ftp://observer:{secret}@192.0.2.84/public"
    if system == "xe":
        yield "wlan", " security wpa psk set-key ascii 0 {secret}"
    if system == "eos":
        yield "macsec", "mac security\n   profile Links\n      key 1234ABCD 7 {secret} fallback"
        yield "isis", "   isis authentication key 7 {secret} level-2"


def _forms(system):
    # The same command table is used for every dialect, even for vendor-specific spellings.
    yield "snmp-community-label", "Community name: {secret}"
    yield "snmp-host", "snmp-server host 192.0.2.86 version 2c {secret} udp-port 162"
    yield "key", "tacacs server Auth\n key 7 {secret}"
    yield "server-private", " server-private 192.0.2.86 key 7 {secret}"
    yield "server-key", " client 192.0.2.86 server-key 7 {secret}"
    yield "config-key", "key config-key password-encrypt {secret}"
    yield "fhrp-text", " standby 1 authentication text {secret}"
    yield "fhrp", " standby 1 authentication {secret}"
    yield "key-octet-string", " key-octet-string 7 {secret} cryptographic-algorithm AES_256_CMAC"
    yield "ikev2-psk", " authentication remote pre-share key {secret}"
    yield "ntp-key", "ntp authentication-key 1 md5 {secret} 7"
    yield "msdp-password", "ip msdp password peer 192.0.2.86 7 {secret}"
    yield "authentication-key", " ip ospf authentication-key 7 {secret}"
    yield "password", " password 7 {secret}"
    yield "nhrp", " ip nhrp authentication {secret}"
    yield "psk-address", " pre-shared-key address 192.0.2.86 key {secret}"
    yield "psk", " pre-shared-key local {secret}"
    yield "isis-password", " isis password {secret} level-1"
    yield "area-password", " area-password {secret} authenticate snp validate"
    yield "token", "token {secret}"
    yield "cvauth-key", " exec /usr/bin/TerminAttr -cvauth=key,{secret} -cvvrf=MGMT"
    if system != "xe":
        yield "wpa-psk", " wpa-psk ascii 0 {secret}"
    if system != "eos":
        yield "isis-key", " isis authentication key 7 {secret} level-2"
    if system == "nxos":
        yield "macsec-key", " key 01 7 {secret}"

    # These use IPsec, free text and the fallback instead of a table entry.
    yield "ospfv3-ipsec", " ipv6 ospf authentication ipsec spi 256 md5 {secret}"
    yield "crypto-map", " set session-key inbound esp 256 cipher {secret} authenticator {secret}"
    yield "hash", " description $9${secret}"
    yield "vtp", "vtp password {secret}"
    yield "ppp", " ppp chap password 0 {secret}"
    if system in ("ios", "xe"):
        yield "two-words", "username observer secret 9 {secret}"
    else:
        yield "one-word", "username observer secret 9 {secret} role network-admin"


def _rule_inputs(system, mode):
    """Values that the fallback alone would not mask: a second word, or one word that ends like a keyword."""
    forms = dict(_original_forms(system)) | dict(_forms(system))
    ios = system in ("ios", "xe")
    fallback = {
        "enable": "enable",
        "server-key": "server-key",
        "key-string": "chain",
        "authentication-key": "authentication-key",
        "neighbor-password": "bgp",
        "password": "password",
        "wpa-psk": "wlan" if system == "xe" else "wpa-psk",
    }
    if not ios:
        fallback["username"] = "secret-9"
    for label, form in fallback.items():
        # Only IOS and IOS XE read the value to the end of the command.
        yield "form", label + ("-words" if ios else "-suffix"), forms[form]
    yield "form", "isis-password-suffix", forms["isis-password"]
    yield "form", "area-password-suffix", forms["area-password"]
    yield "form", "token-words", forms["token"]


def _banners(system):
    body = "Access {secret}\nhostname inside\nusername observer secret public-example"
    if system == "eos":
        yield "single", "banner login\nAccess {secret}\nEOF"
        yield "multi", "banner motd\n" + body + "\nEOF"
        yield "open", "banner motd\n" + body
        # EOS accepts EOF only. The other dialects' delimiters must fail closed here.
        yield "caret-refused", "banner motd ^C\n" + body + "\n^C"
        yield "custom-refused", "banner login #Access {secret}#"
    else:
        yield "single", "banner login #Access {secret}#"
        yield "multi", "banner motd ^C\n" + body + "\n^C"
        yield "custom", "banner motd ~\n" + body + "\n~"
        yield "open", "banner motd ^C\n" + body


def _log_header(system):
    return {
        "nxos": "2026 Mar  4 05:06:07 {public} ",
        "eos": "Mar  4 05:06:07 {public} Cli: ",
    }.get(system, "*Mar  4 05:06:07.123: ")


def _logs(system):
    prefix = _log_header(system) + "%PARSER-5-CFGLOG_LOGGEDCMD: User:observer logged command: "
    commands = {
        "tacacs": "tacacs-server key 7 {secret}",
        "radius": "radius-server host 192.0.2.86 auth-port 1812 key 7 {secret}",
        "neighbor": "neighbor 192.0.2.86 password 7 {secret}",
        "virtual-link": "area 1 virtual-link 192.0.2.86 authentication-key 7 {secret}",
        "key-wrap": "key-wrap encryption-key 7 {secret} message-auth-code-key 7 {secret} format ascii",
        "snmp-host": "snmp-server host 192.0.2.86 version 2c {secret} udp-port 162",
        "hsrp": "standby 1 authentication md5 key-string 7 {secret} timeout 30",
        "ospf": "ip ospf message-digest-key 14 md5 7 {secret}",
        "isakmp": "crypto isakmp key {secret} address 192.0.2.86",
        "snmp-user": "snmp-server user observer Ops v3 auth sha {secret} priv aes 256 {secret}",
    }
    for name, command in commands.items():
        yield name, prefix + command + "\r\n"


def _original_logs(system):
    header = _log_header(system)
    command = "%PARSER-5-CFGLOG_LOGGEDCMD: User:observer logged command: username observer password 7 {secret}"
    failed = "%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user:observer] [Source:192.0.2.85] password={secret}"
    yield "command", header + command + "\r\n"
    yield "failed", header + failed + "\r\n"
    if system == "nxos":
        yield "event", (header + "%VSHD-5-VSHD_SYSLOG_CONFIG_I: auth: {secret}, port 22\n" +
                        header + "%ETHPORT-5-IF_UP: Interface Ethernet1/7 is up in mode trunk\n")


def _additional_inputs(system, mode):
    for name, body in _forms(system):
        yield "form", name, body
    for name, body in _logs(system):
        yield "log", name, body


def _inputs(system, mode):
    for name, body in _original_forms(system):
        yield "form", name, body
    yield "stream", "cuts", " description Přívod\nusername observer secret 9 {secret}"
    for name, body in _banners(system):
        yield "banner", name, body
    # Only IOS treats indented certificate bodies as public up to "quit".
    payload = "3082FF00 password 0102" if system in ("ios", "xe") else "3082ABCD 1234"
    backup = MACRO + "\n" + CERT.format(payload=payload) + "\n!\nsnmp-server community {secret} RO"
    if system in ("ios", "xe"):
        backup = "banner motd ^C\nAccess policy\n^C\n" + backup
    yield "backup", "running", backup
    if mode == "standard" and system in ("ios", "xe"):
        yield "backup", "startup", backup
    for name in ("old", "new", "both", "context", "boundary"):
        yield "diff", name, ""
    for name, body in _original_logs(system):
        yield "log", name, body


def _cases():
    # Append new cases after all existing systems and modes to preserve their probe numbers.
    for inputs in (_inputs, _additional_inputs, _rule_inputs):
        for system in PLATFORMS:
            for mode in ("standard", "strict"):
                for group, name, body in inputs(system, mode):
                    yield Case(system, mode, group, name, body)


CASES = {case.case_id: case for case in _cases()}


def _secret(case_id):
    # Stable and distinct, including between modes. Never part of a pytest parameter or a snapshot.
    index = list(CASES).index(case_id)
    value = "Syn" + f"Probe{index:04d}Zx"
    if CASES[case_id].name.endswith("-words"):
        value += " Alt" + f"Piece{index:04d}Qy"
    if CASES[case_id].name.endswith("-suffix"):
        value += "-key"
    return value


def _frame(case, body, *, startup=False):
    indent = case.indent
    port = {"ios": "GigabitEthernet0/7", "nxos": "Ethernet1/7", "eos": "Ethernet7"}[case.dialect]
    if case.dialect == "ios":
        head = ("Using 100 out of 4096 bytes\n" if startup else IOS_HEADER) + f"version {case.train}\n"
    else:
        head = NX_HEADER if case.dialect == "nxos" else ""
    account = "username reader privilege 1\n" + ("!\n" if case.dialect == "ios" else "")
    return (head + "hostname {public}\n" + account + "interface " + port + "\n" + indent + "description Public link\n" +
            indent + "ip address 192.0.2.80 255.255.255.0\n" + indent + "switchport access vlan 317\n" +
            body + "\n" + ("" if case.dialect == "nxos" else "!\nend\n"))


def _chunks(data, value):
    yield "whole", (data,)
    for size in (1, 7):
        yield str(size), (data[i:i + size] for i in range(0, len(data), size))
    for label, cut in (("value", data.index(value) + len(value) // 2),
                       ("utf8", data.index("ř".encode()) + 1), ("crlf", data.index(b"\r\n") + 1)):
        yield label, (data[:cut], data[cut:])


def _redactor(dialect):
    from netops_helper import plugin_host

    plugin_host.host()
    module = _entry("stream_" + dialect)
    if dialect == "ios":
        return module.StreamRedactor
    if dialect == "eos":
        return _entry("bind").bind_redactor(module.EosStreamRedactor)
    _entry("bind").bind_adapter()
    return module.NxosStreamRedactor


def _capture(case, chunks, known, trace):
    stream = _redactor(case.dialect)(known, "all")
    try:
        for chunk in chunks:
            stream.feed(chunk)
            trace.append(repr(stream))
        content, hidden, count = stream.finish()
        summary = stream.summary()
        trace.append(repr((stream, content, hidden, summary, count)))
        text = content.page(0, content.total)[0]
        return text, (count, len(hidden), summary["credential_redactions"]), None
    except _entry("formats").ConfigurationRedactionError as exc:
        trace.append(repr((str(exc), exc, vars(exc), stream, stream.summary())))
        return "", (), exc.reason
    finally:
        stream.close()


def _maskers(case, source, trace):
    free_text = case.name in ("free", "hash")
    for syntax in _masker_modules():
        masker = syntax.Masker(case.dialect)
        lines, count = [], 0
        for line in source.splitlines():
            free = free_text and line.lstrip().startswith("description ")
            masked, n = masker.text(line) if free else masker.command(line)
            trace.append(repr((masker, masked, n)))
            lines.append(masked)
            count += n
        yield syntax.__name__, ("\n".join(lines) + "\n", (count,), None)
        # A stateless call cannot carry PEM boundaries between lines.
        if case.name != "pem":
            if free_text:
                from netops_core.disclosure import secret_syntax_indented

                if syntax is secret_syntax_indented:
                    rows = [syntax.Masker("ios").text(line) for line in source.splitlines()]
                else:
                    rows = [syntax.mask_text(line) for line in source.splitlines()]
            else:
                rows = [syntax.mask_command(line, case.dialect) for line in source.splitlines()]
            trace.append(repr(rows))
            yield syntax.__name__ + ".single", ("".join(s + "\n" for s, _ in rows), (sum(n for _, n in rows),), None)


def _project(case, text, trace):
    result = _entry("strict").project(case.platform, "log" if case.group == "log" else "config", text)
    trace.append(repr(result))
    return result.text, (len(result.hidden), result.unparsed_lines), result.refused


def _config(case, body, value, trace):
    if case.group in ("form", "stream") and case.dialect != "ios":
        # Native indentation, including nested key-chain commands. EOS-specific forms already have it.
        if case.name not in ("macsec", "isis", "pem"):
            body = "\n".join(case.indent * (len(line) - len(line.lstrip())) + line.lstrip()
                             for line in body.splitlines())
    source = _frame(case, body).replace("{public}", PUBLIC)
    if case.group == "stream":
        source = source.replace("\n", "\r\n")
    if case.group == "form" and case.mode == "standard":
        yield from _maskers(case, source, trace)
    # Only free banner text needs prior knowledge of the value. Syntax cases get no such hint.
    known = (value,) if case.group == "banner" else ()
    refused_banner = case.group == "banner" and case.name in ("open", "caret-refused", "custom-refused")
    if case.mode == "strict" and refused_banner:
        # No standard capture is returned for this input. Probe strict's own refusal as well.
        yield "projection", _project(case, source, trace)
        return
    data = source.encode()
    variants = _chunks(data, value.encode()) if case.group == "stream" else (("whole", (data,)),)
    for label, chunks in variants:
        text, counts, reason = _capture(case, chunks, known, trace)
        trace.append(repr((text, counts, reason)))
        if case.mode == "strict" and reason is None:
            yield label, _project(case, text, trace)
        elif case.group == "form" and reason is None:
            for field, number in zip(("count", "records", "summary"), counts, strict=True):
                yield field, (text, (number,), None)
        else:
            yield label, (text, counts, reason)


def _hunks(case, value):
    """Common prefix, old rows, new rows, common suffix of each synthetic change."""
    secret = "username observer secret 9 " + value
    port = ["interface Ethernet1/9"]
    old, new = [case.indent + "description West"], [case.indent + "description East"]
    if case.group == "backup":
        return [(port, [], case.body.replace("{secret}", value).splitlines(), ["vlan 317"])]
    if case.name == "old":
        old.append(secret)
    elif case.name == "new":
        new.append(secret)
    elif case.name == "both":
        old.append(secret)
        new.append("username observer password 7 " + value)
    elif case.name == "context":
        return [(port, old, new, [secret, "vlan 317"])]
    elif case.name == "boundary":
        # Exactly two lines of trailing/leading context, with a gap between the hunks.
        return [(port, old, new, ["vlan 317", secret]),
                ([secret, "interface Ethernet1/8"], new, old, ["vlan 318"])]
    return [(port, old, new, ["vlan 317"])]


def _side(hunks, side):
    rows = []
    for before, old, new, after in hunks:
        if rows:
            rows.append("vlan 319")
        rows.extend(before + (old if side == "old" else new) + after)
    return "\n".join(rows)


def _device_diff(dialect, hunks):
    """NX-OS context diff and EOS unified diff, including the device's range conventions."""
    nxos = dialect == "nxos"
    rows = (["*** Startup-config", "--- Running-config"] if nxos else
            ["--- flash:/startup-config", "+++ system:/running-config"])
    left = right = 10
    for before, old, new, after in hunks:
        n = len(before) + len(old) + len(after)
        m = len(before) + len(new) + len(after)
        if nxos:
            rows += ["***************", f"*** {left},{left + n - 1} ****"]
            if old:
                rows += ["  " + s for s in before] + ["- " + s for s in old] + ["  " + s for s in after]
            rows += [f"--- {right},{right + m - 1} ----"]
            rows += ["  " + s for s in before] + ["+ " + s for s in new] + ["  " + s for s in after]
        else:
            rows.append(f"@@ -{left},{n} +{right},{m} @@")
            rows += [" " + s for s in before] + ["-" + s for s in old]
            rows += ["+" + s for s in new] + [" " + s for s in after]
        left, right = left + n + 1, right + m + 1
    return "\n".join(rows) + "\n"


def _admin(case, body, value, trace):
    _entry("bootstrap").provide_admin_configuration()
    layers = {"ios": "adapter.ios_save", "nxos": "adapter.exec_nxos", "eos": "adapter.eos_save"}
    module = _entry("admin_host").family_layer(case.dialect, layers[case.dialect])
    hunks = _hunks(case, value)
    if case.dialect == "ios":
        def lines(content, startup):
            source = _frame(case, content, startup=startup).replace("{public}", PUBLIC)
            # The first list is deliberately private. Only the second is a public output.
            pair = module._lines(source, case.train, startup=startup, secrets=())
            trace.append(repr(pair[1]))
            return pair

        if case.group == "backup":
            public = lines(body, case.name == "startup")[1]
        else:
            public = module._diff(lines(_side(hunks, "old"), True), lines(_side(hunks, "new"), False))
    else:
        raw = _device_diff(case.dialect, hunks)
        parse = module.parse_diff if case.dialect == "eos" else module.parse_save_diff
        state = parse(raw, secrets=())
        trace.append(repr(state))
        public = state["diff"]
    return "\n".join(public), (len(public),), None


def _strict_diff(case, value, trace):
    # Admin always returns standard text. Helper compares two projected captures, never a projected diff.
    compare = _entry("compare")
    formats = _entry("formats")
    hunks = _hunks(case, value)
    views, counts = [], []
    for side in ("old", "new"):
        raw = _frame(case, _side(hunks, side)).replace("{public}", PUBLIC)
        capture = _capture(case, [raw.encode()], (), trace)
        trace.append(repr(capture))
        if capture[2]:
            return capture
        text, numbers, reason = _project(case, capture[0], trace)
        if reason:
            return text, numbers, reason
        counts.extend(numbers)
        builder = formats.ContentBuilder(1 << 20, serialized_markers=False)
        builder.add(text)
        views.append(builder.finish())
    out = formats.ContentBuilder(1 << 20, serialized_markers=False)
    if views[0] != views[1]:
        compare._line_diff(views[0], views[1], out, formats.ChangedRecords())
    content = out.finish()
    trace.append(repr(content))
    return content.page(0, content.total)[0], tuple(counts), None


def _outputs(case, value, trace):
    body = case.body.format(secret=value, public=PUBLIC)
    if case.group == "log":
        text = _entry("log").redact_device_log(body, platform=case.platform)
        trace.append(repr(text))
        yield "log", _project(case, text, trace) if case.mode == "strict" else (text, (), None)
    elif case.group in ("backup", "diff") and case.mode == "standard":
        yield "save", _admin(case, body, value, trace)
    elif case.group == "diff":
        yield "compare", _strict_diff(case, value, trace)
    else:
        yield from _config(case, body, value, trace)


# Frozen public text, counts and refusal reason. Counts are masks for forms, masks/records/summary
# for streams, public rows for Admin, and hidden/unparsed per projected input for strict.
IOS_TEXT = (
    'Building configuration...\nCurrent configuration : 0 bytes\nversion 15.7\nhostname {public}\n'
    'username reader privilege 1\n!\ninterface GigabitEthernet0/7\n description Public link\n'
    ' ip address 192.0.2.80 255.255.255.0\n switchport access vlan 317\n'
)
IOS_VIEW = (
    'Building configuration...\nCurrent configuration : 0 bytes\nversion 15.7\nhostname {public}\n'
    '<UNVERIFIED:cisco-ios-opaque-line>\n!\ninterface GigabitEthernet0/7\n description Public link\n'
    ' ip address 192.0.2.80 255.255.255.0\n switchport access vlan 317\n'
)
XE_TEXT = (
    'Building configuration...\nCurrent configuration : 0 bytes\nversion 17.8\nhostname {public}\n'
    'username reader privilege 1\n!\ninterface GigabitEthernet0/7\n description Public link\n'
    ' ip address 192.0.2.80 255.255.255.0\n switchport access vlan 317\n'
)
XE_VIEW = (
    'Building configuration...\nCurrent configuration : 0 bytes\nversion 17.8\nhostname {public}\n'
    '<UNVERIFIED:cisco-ios-opaque-line>\n!\ninterface GigabitEthernet0/7\n description Public link\n'
    ' ip address 192.0.2.80 255.255.255.0\n switchport access vlan 317\n'
)
NXOS_TEXT = (
    '!Command: show running-config\nhostname {public}\nusername reader privilege 1\ninterface Ethernet1/7\n'
    '  description Public link\n  ip address 192.0.2.80 255.255.255.0\n  switchport access vlan 317\n'
)
NXOS_VIEW = (
    '!Command: show running-config\nhostname {public}\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
    'interface Ethernet1/7\n  description Public link\n  ip address 192.0.2.80 255.255.255.0\n'
    '  switchport access vlan 317\n'
)
EOS_TEXT = (
    'hostname {public}\nusername reader privilege 1\ninterface Ethernet7\n   description Public link\n'
    '   ip address 192.0.2.80 255.255.255.0\n   switchport access vlan 317\n'
)
EOS_VIEW = (
    'hostname {public}\n<UNVERIFIED:arista-eos-opaque-line>\ninterface Ethernet7\n   description Public link\n'
    '   ip address 192.0.2.80 255.255.255.0\n   switchport access vlan 317\n'
)

IOS_COMMAND = '*Mar  4 05:06:07.123: %PARSER-5-CFGLOG_LOGGEDCMD: User:observer logged command: '
IOS_HIDDEN_COMMAND = '*Mar  4 05:06:07.123: %PARSER-5-CFGLOG_LOGGEDCMD: <UNVERIFIED:log-body>\n'
NXOS_COMMAND = '2026 Mar  4 05:06:07 {public} %PARSER-5-CFGLOG_LOGGEDCMD: User:observer logged command: '
NXOS_HIDDEN_COMMAND = '2026 Mar  4 05:06:07 {public} %PARSER-5-CFGLOG_LOGGEDCMD: <UNVERIFIED:log-body>\n'
EOS_COMMAND = 'Mar  4 05:06:07 {public} Cli: %PARSER-5-CFGLOG_LOGGEDCMD: User:observer logged command: '
EOS_HIDDEN_COMMAND = 'Mar  4 05:06:07 {public} Cli: %PARSER-5-CFGLOG_LOGGEDCMD: <UNVERIFIED:log-body>\n'

EXPECTED = {
    "ios.standard.backup.running": (
        ('version 15.7\nhostname {public}\nusername reader privilege 1\n'
         'interface GigabitEthernet0/7\n description Public link\n'
         ' ip address 192.0.2.80 255.255.255.0\n switchport access vlan 317\nbanner motd ^C\n'
         'Access policy\n^C\nmacro name ACCESS\n switchport access vlan 317\n'
         ' username observer password 7 {secret}\n@\ncrypto pki certificate chain PublicCA\n'
         ' certificate ca 01\n  3082FF00 password 0102\n  quit\nsnmp-server community {secret} RO\nend'), (20,), None),
    "ios.standard.backup.startup": (
        ('version 15.7\nhostname {public}\nusername reader privilege 1\n'
         'interface GigabitEthernet0/7\n description Public link\n'
         ' ip address 192.0.2.80 255.255.255.0\n switchport access vlan 317\nbanner motd ^C\n'
         'Access policy\n^C\nmacro name ACCESS\n switchport access vlan 317\n'
         ' username observer password 7 {secret}\n@\ncrypto pki certificate chain PublicCA\n'
         ' certificate ca 01\n  3082FF00 password 0102\n  quit\nsnmp-server community {secret} RO\nend'), (20,), None),
    "ios.standard.banner.custom": (
        IOS_TEXT + ('banner motd ~\nAccess {secret}\nhostname inside\n'
                    'username observer secret public-example\n~\n!\nend\n'), (1, 1, 1), None),
    "ios.standard.banner.multi": (
        IOS_TEXT + ('banner motd ^C\nAccess {secret}\nhostname inside\n'
                    'username observer secret public-example\n^C\n!\nend\n'), (1, 1, 1), None),
    "ios.standard.banner.open": ('', (), 'stream-incomplete'),
    "ios.standard.banner.single": (IOS_TEXT + 'banner login #Access {secret}#\n!\nend\n', (1, 1, 1), None),
    "ios.standard.diff.both": (
        ('--- startup-config\n+++ running-config\n@@ -7,6 +7,6 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n-username observer secret 9 {secret}\n'
         '+ description East\n+username observer password 7 {secret}\n vlan 317\n end'), (11,), None),
    "ios.standard.diff.boundary": (
        ('--- startup-config\n+++ running-config\n@@ -7,5 +7,5 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n+ description East\n vlan 317\n'
         ' username observer secret 9 {secret}\n@@ -13,5 +13,5 @@\n'
         ' username observer secret 9 {secret}\n interface Ethernet1/8\n- description East\n'
         '+ description West\n vlan 318\n end'), (16,), None),
    "ios.standard.diff.context": (
        ('--- startup-config\n+++ running-config\n@@ -7,5 +7,5 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n+ description East\n'
         ' username observer secret 9 {secret}\n vlan 317'), (9,), None),
    "ios.standard.diff.new": (
        ('--- startup-config\n+++ running-config\n@@ -7,5 +7,6 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n+ description East\n'
         '+username observer secret 9 {secret}\n vlan 317\n end'), (10,), None),
    "ios.standard.diff.old": (
        ('--- startup-config\n+++ running-config\n@@ -7,6 +7,5 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n-username observer secret 9 {secret}\n'
         '+ description East\n vlan 317\n end'), (10,), None),
    "ios.standard.form.area-password": (
        IOS_TEXT + ' area-password {secret} authenticate snp validate\n!\nend\n', (1,), None),
    "ios.standard.form.authentication-key": (
        IOS_TEXT + ' ip ospf authentication-key 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.config-key": (IOS_TEXT + 'key config-key password-encrypt {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.crypto-map": (
        IOS_TEXT + ' set session-key inbound esp 256 cipher {secret} authenticator {secret}\n!\nend\n', (2,), None),
    "ios.standard.form.cvauth-key": (
        IOS_TEXT + ' exec /usr/bin/TerminAttr -cvauth=key,{secret} -cvvrf=MGMT\n!\nend\n', (1,), None),
    "ios.standard.form.fhrp": (IOS_TEXT + ' standby 1 authentication {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.fhrp-text": (IOS_TEXT + ' standby 1 authentication text {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.hash": (IOS_TEXT + ' description {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.ikev2-psk": (IOS_TEXT + ' authentication remote pre-share key {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.isis-key": (IOS_TEXT + ' isis authentication key 7 {secret} level-2\n!\nend\n', (1,), None),
    "ios.standard.form.isis-password": (IOS_TEXT + ' isis password {secret} level-1\n!\nend\n', (1,), None),
    "ios.standard.form.key": (IOS_TEXT + 'tacacs server Auth\n key 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.key-octet-string": (
        IOS_TEXT + ' key-octet-string 7 {secret} cryptographic-algorithm AES_256_CMAC\n!\nend\n', (1,), None),
    "ios.standard.form.msdp-password": (
        IOS_TEXT + 'ip msdp password peer 192.0.2.86 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.nhrp": (IOS_TEXT + ' ip nhrp authentication {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.ntp-key": (IOS_TEXT + 'ntp authentication-key 1 md5 {secret} 7\n!\nend\n', (1,), None),
    "ios.standard.form.ospfv3-ipsec": (
        IOS_TEXT + ' ipv6 ospf authentication ipsec spi 256 md5 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.password": (IOS_TEXT + ' password 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.ppp": (IOS_TEXT + ' ppp chap password 0 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.psk": (IOS_TEXT + ' pre-shared-key local {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.psk-address": (
        IOS_TEXT + ' pre-shared-key address 192.0.2.86 key {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.server-key": (IOS_TEXT + ' client 192.0.2.86 server-key 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.server-private": (IOS_TEXT + ' server-private 192.0.2.86 key 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.snmp-community-label": (IOS_TEXT + 'Community name: {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.snmp-host": (
        IOS_TEXT + 'snmp-server host 192.0.2.86 version 2c {secret} udp-port 162\n!\nend\n', (1,), None),
    "ios.standard.form.token": (IOS_TEXT + 'token {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.two-words": (IOS_TEXT + 'username observer secret 9 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.vtp": (IOS_TEXT + 'vtp password {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.wpa-psk": (IOS_TEXT + ' wpa-psk ascii 0 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.bgp": (IOS_TEXT + ' neighbor 192.0.2.82 password 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.chain": (IOS_TEXT + 'key chain Links\n key 31\n  key-string 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.community": (IOS_TEXT + 'snmp-server community {secret} RO 42\n!\nend\n', (1,), None),
    "ios.standard.form.enable": (IOS_TEXT + 'enable secret 9 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.free": (
        IOS_TEXT + ' description ftp://observer:{secret}@192.0.2.84/public\n!\nend\n', (1,), None),
    "ios.standard.form.hsrp": (
        IOS_TEXT + ' standby 12 authentication md5 key-string 7 {secret} timeout 30\n!\nend\n', (1,), None),
    "ios.standard.form.ike": (IOS_TEXT + 'crypto isakmp key {secret} address 192.0.2.83\n!\nend\n', (1,), None),
    "ios.standard.form.ospf": (IOS_TEXT + ' ip ospf message-digest-key 14 md5 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.password-0": (IOS_TEXT + 'username observer password 0 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.password-5": (IOS_TEXT + 'username observer password 5 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.password-7": (IOS_TEXT + 'username observer password 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.password-8": (IOS_TEXT + 'username observer password 8 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.password-9": (IOS_TEXT + 'username observer password 9 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.pem": (
        IOS_TEXT + ('-----BEGIN' ' PRIVATE KEY-----\n{secret}\n  {secret}\n-----END PRIVATE KEY-----\n'
                    '!\nend\n'), (2,), None),
    "ios.standard.form.radius": (
        IOS_TEXT + 'radius-server host 192.0.2.81 auth-port 1812 key 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.secret-0": (IOS_TEXT + 'username observer secret 0 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.secret-5": (IOS_TEXT + 'username observer secret 5 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.secret-7": (IOS_TEXT + 'username observer secret 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.secret-8": (IOS_TEXT + 'username observer secret 8 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.secret-9": (IOS_TEXT + 'username observer secret 9 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.snmp-user": (
        IOS_TEXT + ('snmp-server user observer Ops v3 auth sha {secret} priv aes 256 {secret}\n!\n'
                    'end\n'), (2,), None),
    "ios.standard.form.tacacs": (IOS_TEXT + 'tacacs-server key 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.log.hsrp": (
        IOS_COMMAND + 'standby 1 authentication md5 key-string 7 {secret} timeout 30\n', (), None),
    "ios.standard.log.isakmp": (IOS_COMMAND + 'crypto isakmp key {secret} address 192.0.2.86\n', (), None),
    "ios.standard.log.key-wrap": (
        IOS_COMMAND + 'key-wrap encryption-key 7 {secret} message-auth-code-key 7 {secret} format ascii\n', (), None),
    "ios.standard.log.neighbor": (IOS_COMMAND + 'neighbor 192.0.2.86 password 7 {secret}\n', (), None),
    "ios.standard.log.ospf": (IOS_COMMAND + 'ip ospf message-digest-key 14 md5 7 {secret}\n', (), None),
    "ios.standard.log.radius": (
        IOS_COMMAND + 'radius-server host 192.0.2.86 auth-port 1812 key 7 {secret}\n', (), None),
    "ios.standard.log.snmp-host": (
        IOS_COMMAND + 'snmp-server host 192.0.2.86 version 2c {secret} udp-port 162\n', (), None),
    "ios.standard.log.snmp-user": (
        IOS_COMMAND + 'snmp-server user observer Ops v3 auth sha {secret} priv aes 256 {secret}\n', (), None),
    "ios.standard.log.tacacs": (IOS_COMMAND + 'tacacs-server key 7 {secret}\n', (), None),
    "ios.standard.log.virtual-link": (
        IOS_COMMAND + 'area 1 virtual-link 192.0.2.86 authentication-key 7 {secret}\n', (), None),
    "ios.standard.log.command": (
        '*Mar  4 05:06:07.123: %PARSER-5-CFGLOG_LOGGEDCMD: User:observer logged command: username observer password 7 {secret}\n',
        (), None),
    "ios.standard.log.failed": (
        '*Mar  4 05:06:07.123: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user:observer] [Source:192.0.2.85] password={secret}\n',
        (), None),
    "ios.standard.stream.cuts": (
        IOS_TEXT.replace('\n', '\r\n') + (' description P\\u0159\\xedvod\r\n'
                                          'username observer secret 9 {secret}\r\n!\r\nend\r\n'), (1, 1, 1), None),

    "ios.strict.backup.running": (
        IOS_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                    '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                    '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                    '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                    ' <UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
                    ' <UNVERIFIED:cisco-ios-opaque-line>\n!\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                    '!\nend\n'), (13, 0), None),
    "ios.strict.banner.custom": (
        IOS_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                    '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                    '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (6, 0), None),
    "ios.strict.banner.multi": (
        IOS_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                    '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                    '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (6, 0), None),
    "ios.strict.banner.open": (
        ('<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
         ' <UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'), (16, 0), 'stream-incomplete'),
    "ios.strict.banner.single": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.diff.both": ('--- base\n+++ other\n- description West\n+ description East\n', (3, 0, 3, 0), None),
    "ios.strict.diff.boundary": ('--- base\n+++ other\n- description West\n+ description East\n', (7, 0, 7, 0), None),
    "ios.strict.diff.context": ('--- base\n+++ other\n- description West\n+ description East\n', (3, 0, 3, 0), None),
    "ios.strict.diff.new": (
        ('--- base\n+++ other\n- description West\n-vlan 317\n+ description East\n'
         '+<UNVERIFIED:cisco-ios-opaque-line>\n+<UNVERIFIED:cisco-ios-opaque-line>\n'), (1, 0, 3, 0), None),
    "ios.strict.diff.old": (
        ('--- base\n+++ other\n- description West\n-<UNVERIFIED:cisco-ios-opaque-line>\n'
         '-<UNVERIFIED:cisco-ios-opaque-line>\n+ description East\n+vlan 317\n'), (3, 0, 1, 0), None),
    "ios.strict.form.area-password": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.authentication-key": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.config-key": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.crypto-map": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.cvauth-key": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.fhrp": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.fhrp-text": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.hash": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.ikev2-psk": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.isis-key": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.isis-password": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.key": (
        IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (3, 0), None),
    "ios.strict.form.key-octet-string": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.msdp-password": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.nhrp": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.ntp-key": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.ospfv3-ipsec": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.password": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.ppp": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.psk": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.psk-address": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.server-key": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.server-private": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.snmp-community-label": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.snmp-host": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.token": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.two-words": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.vtp": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.wpa-psk": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.bgp": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.chain": (
        IOS_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
                    ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (4, 0), None),
    "ios.strict.form.community": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.enable": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.free": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.hsrp": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.ike": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.ospf": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.password-0": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.password-5": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.password-7": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.password-8": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.password-9": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.pem": (
        IOS_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n{secret}\n  {secret}\n'
                    '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (5, 0), None),
    "ios.strict.form.radius": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.secret-0": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.secret-5": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.secret-7": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.secret-8": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.secret-9": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.snmp-user": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.tacacs": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.log.hsrp": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.isakmp": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.key-wrap": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.neighbor": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.ospf": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.radius": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.snmp-host": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.snmp-user": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.tacacs": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.virtual-link": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "ios.strict.log.command": (
        '*Mar  4 05:06:07.123: %PARSER-5-CFGLOG_LOGGEDCMD: <UNVERIFIED:log-body>\n', (1, 0), None),
    "ios.strict.log.failed": (
        '*Mar  4 05:06:07.123: %SEC_LOGIN-4-LOGIN_FAILED: <UNVERIFIED:log-body>\n', (1, 0), None),
    "ios.strict.stream.cuts": (
        IOS_VIEW.replace('\n', '\r\n') + (' <UNVERIFIED:cisco-ios-opaque-line>\r\n'
                                          '<UNVERIFIED:cisco-ios-opaque-line>\r\n!\r\nend\r\n'), (3, 0), None),

    "xe.standard.backup.running": (
        ('version 17.8\nhostname {public}\nusername reader privilege 1\n'
         'interface GigabitEthernet0/7\n description Public link\n'
         ' ip address 192.0.2.80 255.255.255.0\n switchport access vlan 317\nbanner motd ^C\n'
         'Access policy\n^C\nmacro name ACCESS\n switchport access vlan 317\n'
         ' username observer password 7 {secret}\n@\ncrypto pki certificate chain PublicCA\n'
         ' certificate ca 01\n  3082FF00 password 0102\n  quit\nsnmp-server community {secret} RO\nend'), (20,), None),
    "xe.standard.backup.startup": (
        ('version 17.8\nhostname {public}\nusername reader privilege 1\n'
         'interface GigabitEthernet0/7\n description Public link\n'
         ' ip address 192.0.2.80 255.255.255.0\n switchport access vlan 317\nbanner motd ^C\n'
         'Access policy\n^C\nmacro name ACCESS\n switchport access vlan 317\n'
         ' username observer password 7 {secret}\n@\ncrypto pki certificate chain PublicCA\n'
         ' certificate ca 01\n  3082FF00 password 0102\n  quit\nsnmp-server community {secret} RO\nend'), (20,), None),
    "xe.standard.banner.custom": (
        XE_TEXT + ('banner motd ~\nAccess {secret}\nhostname inside\n'
                   'username observer secret public-example\n~\n!\nend\n'), (1, 1, 1), None),
    "xe.standard.banner.multi": (
        XE_TEXT + ('banner motd ^C\nAccess {secret}\nhostname inside\n'
                   'username observer secret public-example\n^C\n!\nend\n'), (1, 1, 1), None),
    "xe.standard.banner.open": ('', (), 'stream-incomplete'),
    "xe.standard.banner.single": (XE_TEXT + 'banner login #Access {secret}#\n!\nend\n', (1, 1, 1), None),
    "xe.standard.diff.both": (
        ('--- startup-config\n+++ running-config\n@@ -7,6 +7,6 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n-username observer secret 9 {secret}\n'
         '+ description East\n+username observer password 7 {secret}\n vlan 317\n end'), (11,), None),
    "xe.standard.diff.boundary": (
        ('--- startup-config\n+++ running-config\n@@ -7,5 +7,5 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n+ description East\n vlan 317\n'
         ' username observer secret 9 {secret}\n@@ -13,5 +13,5 @@\n'
         ' username observer secret 9 {secret}\n interface Ethernet1/8\n- description East\n'
         '+ description West\n vlan 318\n end'), (16,), None),
    "xe.standard.diff.context": (
        ('--- startup-config\n+++ running-config\n@@ -7,5 +7,5 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n+ description East\n'
         ' username observer secret 9 {secret}\n vlan 317'), (9,), None),
    "xe.standard.diff.new": (
        ('--- startup-config\n+++ running-config\n@@ -7,5 +7,6 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n+ description East\n'
         '+username observer secret 9 {secret}\n vlan 317\n end'), (10,), None),
    "xe.standard.diff.old": (
        ('--- startup-config\n+++ running-config\n@@ -7,6 +7,5 @@\n  switchport access vlan 317\n'
         ' interface Ethernet1/9\n- description West\n-username observer secret 9 {secret}\n'
         '+ description East\n vlan 317\n end'), (10,), None),
    "xe.standard.form.area-password": (
        XE_TEXT + ' area-password {secret} authenticate snp validate\n!\nend\n', (1,), None),
    "xe.standard.form.authentication-key": (XE_TEXT + ' ip ospf authentication-key 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.config-key": (XE_TEXT + 'key config-key password-encrypt {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.crypto-map": (
        XE_TEXT + ' set session-key inbound esp 256 cipher {secret} authenticator {secret}\n!\nend\n', (2,), None),
    "xe.standard.form.cvauth-key": (
        XE_TEXT + ' exec /usr/bin/TerminAttr -cvauth=key,{secret} -cvvrf=MGMT\n!\nend\n', (1,), None),
    "xe.standard.form.fhrp": (XE_TEXT + ' standby 1 authentication {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.fhrp-text": (XE_TEXT + ' standby 1 authentication text {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.hash": (XE_TEXT + ' description {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.ikev2-psk": (XE_TEXT + ' authentication remote pre-share key {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.isis-key": (XE_TEXT + ' isis authentication key 7 {secret} level-2\n!\nend\n', (1,), None),
    "xe.standard.form.isis-password": (XE_TEXT + ' isis password {secret} level-1\n!\nend\n', (1,), None),
    "xe.standard.form.key": (XE_TEXT + 'tacacs server Auth\n key 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.key-octet-string": (
        XE_TEXT + ' key-octet-string 7 {secret} cryptographic-algorithm AES_256_CMAC\n!\nend\n', (1,), None),
    "xe.standard.form.msdp-password": (XE_TEXT + 'ip msdp password peer 192.0.2.86 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.nhrp": (XE_TEXT + ' ip nhrp authentication {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.ntp-key": (XE_TEXT + 'ntp authentication-key 1 md5 {secret} 7\n!\nend\n', (1,), None),
    "xe.standard.form.ospfv3-ipsec": (
        XE_TEXT + ' ipv6 ospf authentication ipsec spi 256 md5 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.password": (XE_TEXT + ' password 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.ppp": (XE_TEXT + ' ppp chap password 0 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.psk": (XE_TEXT + ' pre-shared-key local {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.psk-address": (
        XE_TEXT + ' pre-shared-key address 192.0.2.86 key {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.server-key": (XE_TEXT + ' client 192.0.2.86 server-key 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.server-private": (XE_TEXT + ' server-private 192.0.2.86 key 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.snmp-community-label": (XE_TEXT + 'Community name: {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.snmp-host": (
        XE_TEXT + 'snmp-server host 192.0.2.86 version 2c {secret} udp-port 162\n!\nend\n', (1,), None),
    "xe.standard.form.token": (XE_TEXT + 'token {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.two-words": (XE_TEXT + 'username observer secret 9 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.vtp": (XE_TEXT + 'vtp password {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.bgp": (XE_TEXT + ' neighbor 192.0.2.82 password 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.chain": (XE_TEXT + 'key chain Links\n key 31\n  key-string 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.community": (XE_TEXT + 'snmp-server community {secret} RO 42\n!\nend\n', (1,), None),
    "xe.standard.form.enable": (XE_TEXT + 'enable secret 9 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.free": (
        XE_TEXT + ' description ftp://observer:{secret}@192.0.2.84/public\n!\nend\n', (1,), None),
    "xe.standard.form.hsrp": (
        XE_TEXT + ' standby 12 authentication md5 key-string 7 {secret} timeout 30\n!\nend\n', (1,), None),
    "xe.standard.form.ike": (XE_TEXT + 'crypto isakmp key {secret} address 192.0.2.83\n!\nend\n', (1,), None),
    "xe.standard.form.ospf": (XE_TEXT + ' ip ospf message-digest-key 14 md5 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.password-0": (XE_TEXT + 'username observer password 0 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.password-5": (XE_TEXT + 'username observer password 5 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.password-7": (XE_TEXT + 'username observer password 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.password-8": (XE_TEXT + 'username observer password 8 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.password-9": (XE_TEXT + 'username observer password 9 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.pem": (
        XE_TEXT + ('-----BEGIN' ' PRIVATE KEY-----\n{secret}\n  {secret}\n-----END PRIVATE KEY-----\n'
                   '!\nend\n'), (2,), None),
    "xe.standard.form.radius": (
        XE_TEXT + 'radius-server host 192.0.2.81 auth-port 1812 key 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.secret-0": (XE_TEXT + 'username observer secret 0 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.secret-5": (XE_TEXT + 'username observer secret 5 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.secret-7": (XE_TEXT + 'username observer secret 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.secret-8": (XE_TEXT + 'username observer secret 8 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.secret-9": (XE_TEXT + 'username observer secret 9 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.snmp-user": (
        XE_TEXT + ('snmp-server user observer Ops v3 auth sha-2 256 {secret} priv aes 256 {secret}\n'
                   '!\nend\n'), (2,), None),
    "xe.standard.form.tacacs": (XE_TEXT + 'tacacs-server key 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.wlan": (XE_TEXT + ' security wpa psk set-key ascii 0 {secret}\n!\nend\n', (1,), None),
    "xe.standard.log.hsrp": (
        IOS_COMMAND + 'standby 1 authentication md5 key-string 7 {secret} timeout 30\n', (), None),
    "xe.standard.log.isakmp": (IOS_COMMAND + 'crypto isakmp key {secret} address 192.0.2.86\n', (), None),
    "xe.standard.log.key-wrap": (
        IOS_COMMAND + 'key-wrap encryption-key 7 {secret} message-auth-code-key 7 {secret} format ascii\n', (), None),
    "xe.standard.log.neighbor": (IOS_COMMAND + 'neighbor 192.0.2.86 password 7 {secret}\n', (), None),
    "xe.standard.log.ospf": (IOS_COMMAND + 'ip ospf message-digest-key 14 md5 7 {secret}\n', (), None),
    "xe.standard.log.radius": (
        IOS_COMMAND + 'radius-server host 192.0.2.86 auth-port 1812 key 7 {secret}\n', (), None),
    "xe.standard.log.snmp-host": (
        IOS_COMMAND + 'snmp-server host 192.0.2.86 version 2c {secret} udp-port 162\n', (), None),
    "xe.standard.log.snmp-user": (
        IOS_COMMAND + 'snmp-server user observer Ops v3 auth sha {secret} priv aes 256 {secret}\n', (), None),
    "xe.standard.log.tacacs": (IOS_COMMAND + 'tacacs-server key 7 {secret}\n', (), None),
    "xe.standard.log.virtual-link": (
        IOS_COMMAND + 'area 1 virtual-link 192.0.2.86 authentication-key 7 {secret}\n', (), None),
    "xe.standard.log.command": (
        '*Mar  4 05:06:07.123: %PARSER-5-CFGLOG_LOGGEDCMD: User:observer logged command: username observer password 7 {secret}\n',
        (), None),
    "xe.standard.log.failed": (
        '*Mar  4 05:06:07.123: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user:observer] [Source:192.0.2.85] password={secret}\n',
        (), None),
    "xe.standard.stream.cuts": (
        XE_TEXT.replace('\n', '\r\n') + (' description P\\u0159\\xedvod\r\n'
                                         'username observer secret 9 {secret}\r\n!\r\nend\r\n'), (1, 1, 1), None),

    "xe.strict.backup.running": (
        XE_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                   '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                   '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                   '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                   ' <UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
                   ' <UNVERIFIED:cisco-ios-opaque-line>\n!\n<UNVERIFIED:cisco-ios-opaque-line>\n!\n'
                   'end\n'), (13, 0), None),
    "xe.strict.banner.custom": (
        XE_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                   '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                   '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (6, 0), None),
    "xe.strict.banner.multi": (
        XE_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                   '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
                   '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (6, 0), None),
    "xe.strict.banner.open": (
        ('<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
         ' <UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'
         '<UNVERIFIED:cisco-ios-opaque-line>\n<UNVERIFIED:cisco-ios-opaque-line>\n'), (16, 0), 'stream-incomplete'),
    "xe.strict.banner.single": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.diff.both": ('--- base\n+++ other\n- description West\n+ description East\n', (3, 0, 3, 0), None),
    "xe.strict.diff.boundary": ('--- base\n+++ other\n- description West\n+ description East\n', (7, 0, 7, 0), None),
    "xe.strict.diff.context": ('--- base\n+++ other\n- description West\n+ description East\n', (3, 0, 3, 0), None),
    "xe.strict.diff.new": (
        ('--- base\n+++ other\n- description West\n-vlan 317\n+ description East\n'
         '+<UNVERIFIED:cisco-ios-opaque-line>\n+<UNVERIFIED:cisco-ios-opaque-line>\n'), (1, 0, 3, 0), None),
    "xe.strict.diff.old": (
        ('--- base\n+++ other\n- description West\n-<UNVERIFIED:cisco-ios-opaque-line>\n'
         '-<UNVERIFIED:cisco-ios-opaque-line>\n+ description East\n+vlan 317\n'), (3, 0, 1, 0), None),
    "xe.strict.form.area-password": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.authentication-key": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.config-key": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.crypto-map": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.cvauth-key": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.fhrp": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.fhrp-text": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.hash": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.ikev2-psk": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.isis-key": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.isis-password": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.key": (
        XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (3, 0), None),
    "xe.strict.form.key-octet-string": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.msdp-password": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.nhrp": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.ntp-key": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.ospfv3-ipsec": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.password": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.ppp": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.psk": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.psk-address": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.server-key": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.server-private": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.snmp-community-label": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.snmp-host": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.token": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.two-words": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.vtp": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.bgp": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.chain": (
        XE_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
                   ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (4, 0), None),
    "xe.strict.form.community": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.enable": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.free": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.hsrp": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.ike": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.ospf": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.password-0": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.password-5": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.password-7": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.password-8": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.password-9": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.pem": (
        XE_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n{secret}\n  {secret}\n'
                   '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (5, 0), None),
    "xe.strict.form.radius": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.secret-0": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.secret-5": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.secret-7": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.secret-8": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.secret-9": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.snmp-user": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.tacacs": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.wlan": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.log.hsrp": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.isakmp": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.key-wrap": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.neighbor": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.ospf": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.radius": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.snmp-host": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.snmp-user": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.tacacs": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.virtual-link": (IOS_HIDDEN_COMMAND, (1, 0), None),
    "xe.strict.log.command": (
        '*Mar  4 05:06:07.123: %PARSER-5-CFGLOG_LOGGEDCMD: <UNVERIFIED:log-body>\n', (1, 0), None),
    "xe.strict.log.failed": (
        '*Mar  4 05:06:07.123: %SEC_LOGIN-4-LOGIN_FAILED: <UNVERIFIED:log-body>\n', (1, 0), None),
    "xe.strict.stream.cuts": (
        XE_VIEW.replace('\n', '\r\n') + (' <UNVERIFIED:cisco-ios-opaque-line>\r\n'
                                         '<UNVERIFIED:cisco-ios-opaque-line>\r\n!\r\nend\r\n'), (3, 0), None),

    "nxos.standard.backup.running": (
        ('*** Startup-config\n--- Running-config\n***************\n*** 10,11 ****\n--- 10,21 ----\n'
         '  interface Ethernet1/9\n+ macro name ACCESS\n+  switchport access vlan 317\n'
         '+  username observer password 7 {secret}\n+ @\n+ crypto pki certificate chain PublicCA\n'
         '+  certificate ca 01\n+   3082ABCD 1234\n+   quit\n+ !\n'
         '+ snmp-server community {secret} RO\n  vlan 317'), (17,), None),
    "nxos.standard.banner.custom": (
        NXOS_TEXT + ('banner motd ~\nAccess {secret}\nhostname inside\n'
                     'username observer secret public-example\n~\n'), (1, 1, 1), None),
    "nxos.standard.banner.multi": (
        NXOS_TEXT + ('banner motd ^C\nAccess {secret}\nhostname inside\n'
                     'username observer secret public-example\n^C\n'), (1, 1, 1), None),
    "nxos.standard.banner.open": ('', (), 'stream-incomplete'),
    "nxos.standard.banner.single": (NXOS_TEXT + 'banner login #Access {secret}#\n', (1, 1, 1), None),
    "nxos.standard.diff.both": (
        ('*** Startup-config\n--- Running-config\n***************\n*** 10,13 ****\n'
         '  interface Ethernet1/9\n-   description West\n- username observer secret 9 {secret}\n'
         '  vlan 317\n--- 10,13 ----\n  interface Ethernet1/9\n+   description East\n'
         '+ username observer password 7 {secret}\n  vlan 317'), (13,), None),
    "nxos.standard.diff.boundary": (
        ('*** Startup-config\n--- Running-config\n***************\n*** 10,13 ****\n'
         '  interface Ethernet1/9\n-   description West\n  vlan 317\n'
         '  username observer secret 9 {secret}\n--- 10,13 ----\n  interface Ethernet1/9\n'
         '+   description East\n  vlan 317\n  username observer secret 9 {secret}\n'
         '***************\n*** 15,18 ****\n  username observer secret 9 {secret}\n'
         '  interface Ethernet1/8\n-   description East\n  vlan 318\n--- 15,18 ----\n'
         '  username observer secret 9 {secret}\n  interface Ethernet1/8\n+   description West\n'
         '  vlan 318'), (24,), None),
    "nxos.standard.diff.context": (
        ('*** Startup-config\n--- Running-config\n***************\n*** 10,13 ****\n'
         '  interface Ethernet1/9\n-   description West\n  username observer secret 9 {secret}\n'
         '  vlan 317\n--- 10,13 ----\n  interface Ethernet1/9\n+   description East\n'
         '  username observer secret 9 {secret}\n  vlan 317'), (13,), None),
    "nxos.standard.diff.new": (
        ('*** Startup-config\n--- Running-config\n***************\n*** 10,12 ****\n'
         '  interface Ethernet1/9\n-   description West\n  vlan 317\n--- 10,13 ----\n'
         '  interface Ethernet1/9\n+   description East\n+ username observer secret 9 {secret}\n'
         '  vlan 317'), (12,), None),
    "nxos.standard.diff.old": (
        ('*** Startup-config\n--- Running-config\n***************\n*** 10,13 ****\n'
         '  interface Ethernet1/9\n-   description West\n- username observer secret 9 {secret}\n'
         '  vlan 317\n--- 10,12 ----\n  interface Ethernet1/9\n+   description East\n  vlan 317'), (12,), None),
    "nxos.standard.form.area-password": (
        NXOS_TEXT + '  area-password {secret} authenticate snp validate\n', (1,), None),
    "nxos.standard.form.authentication-key": (NXOS_TEXT + '  ip ospf authentication-key 7 {secret}\n', (1,), None),
    "nxos.standard.form.config-key": (NXOS_TEXT + 'key config-key password-encrypt {secret}\n', (1,), None),
    "nxos.standard.form.crypto-map": (
        NXOS_TEXT + '  set session-key inbound esp 256 cipher {secret} authenticator {secret}\n', (2,), None),
    "nxos.standard.form.cvauth-key": (
        NXOS_TEXT + '  exec /usr/bin/TerminAttr -cvauth=key,{secret} -cvvrf=MGMT\n', (1,), None),
    "nxos.standard.form.fhrp": (NXOS_TEXT + '  standby 1 authentication {secret}\n', (1,), None),
    "nxos.standard.form.fhrp-text": (NXOS_TEXT + '  standby 1 authentication text {secret}\n', (1,), None),
    "nxos.standard.form.hash": (NXOS_TEXT + '  description {secret}\n', (1,), None),
    "nxos.standard.form.ikev2-psk": (NXOS_TEXT + '  authentication remote pre-share key {secret}\n', (1,), None),
    "nxos.standard.form.isis-key": (NXOS_TEXT + '  isis authentication key 7 {secret} level-2\n', (1,), None),
    "nxos.standard.form.isis-password": (NXOS_TEXT + '  isis password {secret} level-1\n', (1,), None),
    "nxos.standard.form.key": (NXOS_TEXT + 'tacacs server Auth\n  key 7 {secret}\n', (1,), None),
    "nxos.standard.form.key-octet-string": (
        NXOS_TEXT + '  key-octet-string 7 {secret} cryptographic-algorithm AES_256_CMAC\n', (1,), None),
    "nxos.standard.form.macsec-key": (NXOS_TEXT + '  key 01 7 {secret}\n', (1,), None),
    "nxos.standard.form.msdp-password": (NXOS_TEXT + 'ip msdp password peer 192.0.2.86 7 {secret}\n', (1,), None),
    "nxos.standard.form.nhrp": (NXOS_TEXT + '  ip nhrp authentication {secret}\n', (1,), None),
    "nxos.standard.form.ntp-key": (NXOS_TEXT + 'ntp authentication-key 1 md5 {secret} 7\n', (1,), None),
    "nxos.standard.form.one-word": (
        NXOS_TEXT + 'username observer secret 9 {secret} role network-admin\n', (1,), None),
    "nxos.standard.form.ospfv3-ipsec": (
        NXOS_TEXT + '  ipv6 ospf authentication ipsec spi 256 md5 {secret}\n', (1,), None),
    "nxos.standard.form.password": (NXOS_TEXT + '  password 7 {secret}\n', (1,), None),
    "nxos.standard.form.ppp": (NXOS_TEXT + '  ppp chap password 0 {secret}\n', (1,), None),
    "nxos.standard.form.psk": (NXOS_TEXT + '  pre-shared-key local {secret}\n', (1,), None),
    "nxos.standard.form.psk-address": (NXOS_TEXT + '  pre-shared-key address 192.0.2.86 key {secret}\n', (1,), None),
    "nxos.standard.form.server-key": (NXOS_TEXT + '  client 192.0.2.86 server-key 7 {secret}\n', (1,), None),
    "nxos.standard.form.server-private": (NXOS_TEXT + '  server-private 192.0.2.86 key 7 {secret}\n', (1,), None),
    "nxos.standard.form.snmp-community-label": (NXOS_TEXT + 'Community name: {secret}\n', (1,), None),
    "nxos.standard.form.snmp-host": (
        NXOS_TEXT + 'snmp-server host 192.0.2.86 version 2c {secret} udp-port 162\n', (1,), None),
    "nxos.standard.form.token": (NXOS_TEXT + 'token {secret}\n', (1,), None),
    "nxos.standard.form.vtp": (NXOS_TEXT + 'vtp password {secret}\n', (1,), None),
    "nxos.standard.form.wpa-psk": (NXOS_TEXT + '  wpa-psk ascii 0 {secret}\n', (1,), None),
    "nxos.standard.form.bgp": (NXOS_TEXT + '  neighbor 192.0.2.82 password 7 {secret}\n', (1,), None),
    "nxos.standard.form.chain": (NXOS_TEXT + 'key chain Links\n  key 31\n    key-string 7 {secret}\n', (1,), None),
    "nxos.standard.form.community": (
        NXOS_TEXT + 'snmp-server community {secret} group network-operator\n', (1,), None),
    "nxos.standard.form.enable": (NXOS_TEXT + 'enable secret 9 {secret}\n', (1,), None),
    "nxos.standard.form.free": (NXOS_TEXT + '  description ftp://observer:{secret}@192.0.2.84/public\n', (1,), None),
    "nxos.standard.form.hsrp": (
        NXOS_TEXT + '  standby 12 authentication md5 key-string 7 {secret} timeout 30\n', (1,), None),
    "nxos.standard.form.ike": (NXOS_TEXT + 'crypto isakmp key {secret} address 192.0.2.83\n', (1,), None),
    "nxos.standard.form.ospf": (NXOS_TEXT + '  ip ospf message-digest-key 14 md5 7 {secret}\n', (1,), None),
    "nxos.standard.form.password-0": (
        NXOS_TEXT + 'username observer password 0 {secret} role network-admin\n', (1,), None),
    "nxos.standard.form.password-5": (
        NXOS_TEXT + 'username observer password 5 {secret} role network-admin\n', (1,), None),
    "nxos.standard.form.password-7": (
        NXOS_TEXT + 'username observer password 7 {secret} role network-admin\n', (1,), None),
    "nxos.standard.form.password-8": (
        NXOS_TEXT + 'username observer password 8 {secret} role network-admin\n', (1,), None),
    "nxos.standard.form.password-9": (
        NXOS_TEXT + 'username observer password 9 {secret} role network-admin\n', (1,), None),
    "nxos.standard.form.pem": (
        NXOS_TEXT + ('-----BEGIN' ' PRIVATE KEY-----\n{secret}\n  {secret}\n'
                     '-----END PRIVATE KEY-----\n'), (2,), None),
    "nxos.standard.form.radius": (
        NXOS_TEXT + 'radius-server host 192.0.2.81 auth-port 1812 key 7 {secret}\n', (1,), None),
    "nxos.standard.form.secret-0": (NXOS_TEXT + 'username observer secret 0 {secret}\n', (1,), None),
    "nxos.standard.form.secret-5": (NXOS_TEXT + 'username observer secret 5 {secret}\n', (1,), None),
    "nxos.standard.form.secret-7": (NXOS_TEXT + 'username observer secret 7 {secret}\n', (1,), None),
    "nxos.standard.form.secret-8": (NXOS_TEXT + 'username observer secret 8 {secret}\n', (1,), None),
    "nxos.standard.form.secret-9": (NXOS_TEXT + 'username observer secret 9 {secret}\n', (1,), None),
    "nxos.standard.form.snmp-user": (
        NXOS_TEXT + 'snmp-server user observer network-admin auth sha {secret} priv aes-128 {secret} localizedkey\n',
        (2,), None),
    "nxos.standard.form.tacacs": (NXOS_TEXT + 'tacacs-server key 7 {secret}\n', (1,), None),
    "nxos.standard.log.hsrp": (
        NXOS_COMMAND + 'standby 1 authentication md5 key-string 7 {secret} timeout 30\n', (), None),
    "nxos.standard.log.isakmp": (NXOS_COMMAND + 'crypto isakmp key {secret} address 192.0.2.86\n', (), None),
    "nxos.standard.log.key-wrap": (
        NXOS_COMMAND + 'key-wrap encryption-key 7 {secret} message-auth-code-key 7 {secret} format ascii\n', (), None),
    "nxos.standard.log.neighbor": (NXOS_COMMAND + 'neighbor 192.0.2.86 password 7 {secret}\n', (), None),
    "nxos.standard.log.ospf": (NXOS_COMMAND + 'ip ospf message-digest-key 14 md5 7 {secret}\n', (), None),
    "nxos.standard.log.radius": (
        NXOS_COMMAND + 'radius-server host 192.0.2.86 auth-port 1812 key 7 {secret}\n', (), None),
    "nxos.standard.log.snmp-host": (
        NXOS_COMMAND + 'snmp-server host 192.0.2.86 version 2c {secret} udp-port 162\n', (), None),
    "nxos.standard.log.snmp-user": (
        NXOS_COMMAND + 'snmp-server user observer Ops v3 auth sha {secret} priv aes 256 {secret}\n', (), None),
    "nxos.standard.log.tacacs": (NXOS_COMMAND + 'tacacs-server key 7 {secret}\n', (), None),
    "nxos.standard.log.virtual-link": (
        NXOS_COMMAND + 'area 1 virtual-link 192.0.2.86 authentication-key 7 {secret}\n', (), None),
    "nxos.standard.log.command": (
        '2026 Mar  4 05:06:07 {public} %PARSER-5-CFGLOG_LOGGEDCMD: User:observer logged command: username observer password 7 {secret}\n',
        (), None),
    "nxos.standard.log.event": (
        ('2026 Mar  4 05:06:07 {public} %VSHD-5-VSHD_SYSLOG_CONFIG_I: auth: {secret}, port 22\n'
         '2026 Mar  4 05:06:07 {public} %ETHPORT-5-IF_UP: Interface Ethernet1/7 is up in mode trunk\n'), (), None),
    "nxos.standard.log.failed": (
        '2026 Mar  4 05:06:07 {public} %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user:observer] [Source:192.0.2.85] password={secret}\n',
        (), None),
    "nxos.standard.stream.cuts": (
        NXOS_TEXT.replace('\n', '\r\n') + ('  description P\\u0159\\xedvod\r\n'
                                           'username observer secret 9 {secret}\r\n'), (1, 1, 1), None),

    "nxos.strict.backup.running": (
        NXOS_VIEW + ('<UNVERIFIED:cisco-nxos-opaque-line>\n <UNVERIFIED:cisco-nxos-opaque-line>\n'
                     ' <UNVERIFIED:cisco-nxos-opaque-line>\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
                     '<UNVERIFIED:cisco-nxos-opaque-line>\n <UNVERIFIED:cisco-nxos-opaque-line>\n'
                     ' <UNVERIFIED:cisco-nxos-opaque-line>\n <UNVERIFIED:cisco-nxos-opaque-line>\n'
                     '!\n<UNVERIFIED:cisco-nxos-opaque-line>\n'), (10, 0), None),
    "nxos.strict.banner.custom": (
        NXOS_VIEW + ('<UNVERIFIED:cisco-nxos-opaque-line>\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
                     '<UNVERIFIED:cisco-nxos-opaque-line>\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
                     '<UNVERIFIED:cisco-nxos-opaque-line>\n'), (6, 0), None),
    "nxos.strict.banner.multi": (
        NXOS_VIEW + ('<UNVERIFIED:cisco-nxos-opaque-line>\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
                     '<UNVERIFIED:cisco-nxos-opaque-line>\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
                     '<UNVERIFIED:cisco-nxos-opaque-line>\n'), (6, 0), None),
    "nxos.strict.banner.open": (
        ('<UNVERIFIED:cisco-nxos-opaque-line>\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
         '<UNVERIFIED:cisco-nxos-opaque-line>\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
         ' <UNVERIFIED:cisco-nxos-opaque-line>\n <UNVERIFIED:cisco-nxos-opaque-line>\n'
         ' <UNVERIFIED:cisco-nxos-opaque-line>\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
         '<UNVERIFIED:cisco-nxos-opaque-line>\n<UNVERIFIED:cisco-nxos-opaque-line>\n'
         '<UNVERIFIED:cisco-nxos-opaque-line>\n'), (11, 0), 'stream-incomplete'),
    "nxos.strict.banner.single": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.diff.both": ('--- base\n+++ other\n-  description West\n+  description East\n', (2, 0, 2, 0), None),
    "nxos.strict.diff.boundary": (
        ('--- base\n+++ other\n-  description West\n+  description East\n-  description East\n'
         '+  description West\n'), (3, 0, 3, 0), None),
    "nxos.strict.diff.context": (
        '--- base\n+++ other\n-  description West\n+  description East\n', (2, 0, 2, 0), None),
    "nxos.strict.diff.new": (
        ('--- base\n+++ other\n-  description West\n+  description East\n'
         '+<UNVERIFIED:cisco-nxos-opaque-line>\n'), (1, 0, 2, 0), None),
    "nxos.strict.diff.old": (
        ('--- base\n+++ other\n-  description West\n-<UNVERIFIED:cisco-nxos-opaque-line>\n'
         '+  description East\n'), (2, 0, 1, 0), None),
    "nxos.strict.form.area-password": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.authentication-key": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.config-key": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.crypto-map": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.cvauth-key": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.fhrp": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.fhrp-text": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.hash": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.ikev2-psk": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.isis-key": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.isis-password": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.key": (
        NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n <UNVERIFIED:cisco-nxos-opaque-line>\n', (3, 0), None),
    "nxos.strict.form.key-octet-string": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.macsec-key": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.msdp-password": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.nhrp": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.ntp-key": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.one-word": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.ospfv3-ipsec": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.password": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.ppp": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.psk": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.psk-address": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.server-key": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.server-private": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.snmp-community-label": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.snmp-host": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.token": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.vtp": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.wpa-psk": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.bgp": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.chain": (
        NXOS_VIEW + ('<UNVERIFIED:cisco-nxos-opaque-line>\n <UNVERIFIED:cisco-nxos-opaque-line>\n'
                     ' <UNVERIFIED:cisco-nxos-opaque-line>\n'), (4, 0), None),
    "nxos.strict.form.community": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.enable": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.free": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.hsrp": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.ike": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.ospf": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.password-0": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.password-5": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.password-7": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.password-8": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.password-9": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.pem": (
        NXOS_VIEW + ('<UNVERIFIED:cisco-nxos-opaque-line>\n{secret}\n  {secret}\n'
                     '<UNVERIFIED:cisco-nxos-opaque-line>\n'), (5, 0), None),
    "nxos.strict.form.radius": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.secret-0": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.secret-5": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.secret-7": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.secret-8": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.secret-9": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.snmp-user": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.tacacs": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.log.hsrp": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.isakmp": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.key-wrap": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.neighbor": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.ospf": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.radius": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.snmp-host": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.snmp-user": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.tacacs": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.virtual-link": (NXOS_HIDDEN_COMMAND, (1, 0), None),
    "nxos.strict.log.command": (
        '2026 Mar  4 05:06:07 {public} %PARSER-5-CFGLOG_LOGGEDCMD: <UNVERIFIED:log-body>\n', (1, 0), None),
    "nxos.strict.log.event": (
        ('2026 Mar  4 05:06:07 {public} %VSHD-5-VSHD_SYSLOG_CONFIG_I: <UNVERIFIED:log-body>\n'
         '2026 Mar  4 05:06:07 {public} %ETHPORT-5-IF_UP: Interface Ethernet1/7 is up in mode trunk\n'),
        (1, 0), None),
    "nxos.strict.log.failed": (
        '2026 Mar  4 05:06:07 {public} %SEC_LOGIN-4-LOGIN_FAILED: <UNVERIFIED:log-body>\n', (1, 0), None),
    "nxos.strict.stream.cuts": (
        NXOS_VIEW.replace('\n', '\r\n') + (' <UNVERIFIED:cisco-nxos-opaque-line>\r\n'
                                           '<UNVERIFIED:cisco-nxos-opaque-line>\r\n'), (3, 0), None),

    "eos.standard.backup.running": (
        ('--- flash:/startup-config\n+++ system:/running-config\n@@ -10,2 +10,12 @@\n'
         ' interface Ethernet1/9\n+macro name ACCESS\n+ switchport access vlan 317\n'
         '+ username observer password 7 {secret}\n+@\n+crypto pki certificate chain PublicCA\n'
         '+ certificate ca 01\n+  3082ABCD 1234\n+  quit\n+!\n+snmp-server community {secret} RO\n'
         ' vlan 317'), (15,), None),
    "eos.standard.banner.caret-refused": ('', (), 'redaction-unverifiable'),
    "eos.standard.banner.custom-refused": ('', (), 'redaction-unverifiable'),
    "eos.standard.banner.multi": (
        EOS_TEXT + ('banner motd\nAccess {secret}\nhostname inside\n'
                    'username observer secret public-example\nEOF\n!\nend\n'), (1, 1, 1), None),
    "eos.standard.banner.open": ('', (), 'stream-incomplete'),
    "eos.standard.banner.single": (EOS_TEXT + 'banner login\nAccess {secret}\nEOF\n!\nend\n', (1, 1, 1), None),
    "eos.standard.diff.both": (
        ('--- flash:/startup-config\n+++ system:/running-config\n@@ -10,4 +10,4 @@\n'
         ' interface Ethernet1/9\n-   description West\n-username observer secret 9 {secret}\n'
         '+   description East\n+username observer password 7 {secret}\n vlan 317'), (9,), None),
    "eos.standard.diff.boundary": (
        ('--- flash:/startup-config\n+++ system:/running-config\n@@ -10,4 +10,4 @@\n'
         ' interface Ethernet1/9\n-   description West\n+   description East\n vlan 317\n'
         ' username observer secret 9 {secret}\n@@ -15,4 +15,4 @@\n'
         ' username observer secret 9 {secret}\n interface Ethernet1/8\n-   description East\n'
         '+   description West\n vlan 318'), (14,), None),
    "eos.standard.diff.context": (
        ('--- flash:/startup-config\n+++ system:/running-config\n@@ -10,4 +10,4 @@\n'
         ' interface Ethernet1/9\n-   description West\n+   description East\n'
         ' username observer secret 9 {secret}\n vlan 317'), (8,), None),
    "eos.standard.diff.new": (
        ('--- flash:/startup-config\n+++ system:/running-config\n@@ -10,3 +10,4 @@\n'
         ' interface Ethernet1/9\n-   description West\n+   description East\n'
         '+username observer secret 9 {secret}\n vlan 317'), (8,), None),
    "eos.standard.diff.old": (
        ('--- flash:/startup-config\n+++ system:/running-config\n@@ -10,4 +10,3 @@\n'
         ' interface Ethernet1/9\n-   description West\n-username observer secret 9 {secret}\n'
         '+   description East\n vlan 317'), (8,), None),
    "eos.standard.form.area-password": (
        EOS_TEXT + '   area-password {secret} authenticate snp validate\n!\nend\n', (1,), None),
    "eos.standard.form.authentication-key": (
        EOS_TEXT + '   ip ospf authentication-key 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.config-key": (EOS_TEXT + 'key config-key password-encrypt {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.crypto-map": (
        EOS_TEXT + '   set session-key inbound esp 256 cipher {secret} authenticator {secret}\n!\nend\n', (2,), None),
    "eos.standard.form.cvauth-key": (
        EOS_TEXT + '   exec /usr/bin/TerminAttr -cvauth=key,{secret} -cvvrf=MGMT\n!\nend\n', (1,), None),
    "eos.standard.form.fhrp": (EOS_TEXT + '   standby 1 authentication {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.fhrp-text": (EOS_TEXT + '   standby 1 authentication text {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.hash": (EOS_TEXT + '   description {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.ikev2-psk": (
        EOS_TEXT + '   authentication remote pre-share key {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.isis-password": (EOS_TEXT + '   isis password {secret} level-1\n!\nend\n', (1,), None),
    "eos.standard.form.key": (EOS_TEXT + 'tacacs server Auth\n   key 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.key-octet-string": (
        EOS_TEXT + '   key-octet-string 7 {secret} cryptographic-algorithm AES_256_CMAC\n!\nend\n', (1,), None),
    "eos.standard.form.msdp-password": (
        EOS_TEXT + 'ip msdp password peer 192.0.2.86 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.nhrp": (EOS_TEXT + '   ip nhrp authentication {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.ntp-key": (EOS_TEXT + 'ntp authentication-key 1 md5 {secret} 7\n!\nend\n', (1,), None),
    "eos.standard.form.one-word": (
        EOS_TEXT + 'username observer secret 9 {secret} role network-admin\n!\nend\n', (1,), None),
    "eos.standard.form.ospfv3-ipsec": (
        EOS_TEXT + '   ipv6 ospf authentication ipsec spi 256 md5 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.password": (EOS_TEXT + '   password 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.ppp": (EOS_TEXT + '   ppp chap password 0 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.psk": (EOS_TEXT + '   pre-shared-key local {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.psk-address": (
        EOS_TEXT + '   pre-shared-key address 192.0.2.86 key {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.server-key": (EOS_TEXT + '   client 192.0.2.86 server-key 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.server-private": (
        EOS_TEXT + '   server-private 192.0.2.86 key 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.snmp-community-label": (EOS_TEXT + 'Community name: {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.snmp-host": (
        EOS_TEXT + 'snmp-server host 192.0.2.86 version 2c {secret} udp-port 162\n!\nend\n', (1,), None),
    "eos.standard.form.token": (EOS_TEXT + 'token {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.vtp": (EOS_TEXT + 'vtp password {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.wpa-psk": (EOS_TEXT + '   wpa-psk ascii 0 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.bgp": (EOS_TEXT + '   neighbor 192.0.2.82 password 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.chain": (
        EOS_TEXT + 'key chain Links\n   key 31\n      key-string 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.community": (EOS_TEXT + 'snmp-server community {secret} RO 42\n!\nend\n', (1,), None),
    "eos.standard.form.enable": (EOS_TEXT + 'enable secret 9 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.free": (
        EOS_TEXT + '   description ftp://observer:{secret}@192.0.2.84/public\n!\nend\n', (1,), None),
    "eos.standard.form.hsrp": (
        EOS_TEXT + '   standby 12 authentication md5 key-string 7 {secret} timeout 30\n!\nend\n', (1,), None),
    "eos.standard.form.ike": (EOS_TEXT + 'crypto isakmp key {secret} address 192.0.2.83\n!\nend\n', (1,), None),
    "eos.standard.form.isis": (EOS_TEXT + '   isis authentication key 7 {secret} level-2\n!\nend\n', (1,), None),
    "eos.standard.form.macsec": (
        EOS_TEXT + ('mac security\n   profile Links\n      key 1234ABCD 7 {secret} fallback\n!\n'
                    'end\n'), (1,), None),
    "eos.standard.form.ospf": (EOS_TEXT + '   ip ospf message-digest-key 14 md5 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.password-0": (EOS_TEXT + 'username observer password 0 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.password-5": (EOS_TEXT + 'username observer password 5 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.password-7": (EOS_TEXT + 'username observer password 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.password-8": (EOS_TEXT + 'username observer password 8 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.password-9": (EOS_TEXT + 'username observer password 9 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.pem": (
        EOS_TEXT + ('-----BEGIN' ' PRIVATE KEY-----\n{secret}\n  {secret}\n-----END PRIVATE KEY-----\n'
                    '!\nend\n'), (2,), None),
    "eos.standard.form.radius": (
        EOS_TEXT + 'radius-server host 192.0.2.81 auth-port 1812 key 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.secret-0": (EOS_TEXT + 'username observer secret 0 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.secret-5": (EOS_TEXT + 'username observer secret 5 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.secret-7": (EOS_TEXT + 'username observer secret 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.secret-8": (EOS_TEXT + 'username observer secret 8 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.secret-9": (EOS_TEXT + 'username observer secret 9 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.snmp-user": (
        EOS_TEXT + ('snmp-server user observer Ops v3 localized 8000000201 auth sha256 {secret} priv aes256 {secret}\n'
                    '!\nend\n'), (2,), None),
    "eos.standard.form.tacacs": (EOS_TEXT + 'tacacs-server key 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.log.hsrp": (
        EOS_COMMAND + 'standby 1 authentication md5 key-string 7 {secret} timeout 30\n', (), None),
    "eos.standard.log.isakmp": (EOS_COMMAND + 'crypto isakmp key {secret} address 192.0.2.86\n', (), None),
    "eos.standard.log.key-wrap": (
        EOS_COMMAND + 'key-wrap encryption-key 7 {secret} message-auth-code-key 7 {secret} format ascii\n', (), None),
    "eos.standard.log.neighbor": (EOS_COMMAND + 'neighbor 192.0.2.86 password 7 {secret}\n', (), None),
    "eos.standard.log.ospf": (EOS_COMMAND + 'ip ospf message-digest-key 14 md5 7 {secret}\n', (), None),
    "eos.standard.log.radius": (
        EOS_COMMAND + 'radius-server host 192.0.2.86 auth-port 1812 key 7 {secret}\n', (), None),
    "eos.standard.log.snmp-host": (
        EOS_COMMAND + 'snmp-server host 192.0.2.86 version 2c {secret} udp-port 162\n', (), None),
    "eos.standard.log.snmp-user": (
        EOS_COMMAND + 'snmp-server user observer Ops v3 auth sha {secret} priv aes 256 {secret}\n', (), None),
    "eos.standard.log.tacacs": (EOS_COMMAND + 'tacacs-server key 7 {secret}\n', (), None),
    "eos.standard.log.virtual-link": (
        EOS_COMMAND + 'area 1 virtual-link 192.0.2.86 authentication-key 7 {secret}\n', (), None),
    "eos.standard.log.command": (
        'Mar  4 05:06:07 {public} Cli: %PARSER-5-CFGLOG_LOGGEDCMD: User:observer logged command: username observer password 7 {secret}\n',
        (), None),
    "eos.standard.log.failed": (
        'Mar  4 05:06:07 {public} Cli: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user:observer] [Source:192.0.2.85] password={secret}\n',
        (), None),
    "eos.standard.stream.cuts": (
        EOS_TEXT.replace('\n', '\r\n') + ('   description P\\u0159\\xedvod\r\n'
                                          'username observer secret 9 {secret}\r\n!\r\nend\r\n'), (1, 1, 1), None),

    "eos.strict.backup.running": (
        EOS_VIEW + ('<UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
                    ' <UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
                    '<UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
                    ' <UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
                    '!\n<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n'), (10, 0), None),
    "eos.strict.banner.caret-refused": (
        ('<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
         ' <UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n'), (13, 0), 'unknown-banner-form'),
    "eos.strict.banner.custom-refused": (
        ('<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
         ' <UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n'), (9, 0), 'unknown-banner-form'),
    "eos.strict.banner.multi": (
        EOS_VIEW + ('<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
                    '<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
                    '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n'), (6, 0), None),
    "eos.strict.banner.open": (
        ('<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
         ' <UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
         '<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'), (12, 0), 'stream-incomplete'),
    "eos.strict.banner.single": (
        EOS_VIEW + ('<UNVERIFIED:arista-eos-opaque-line>\n<UNVERIFIED:arista-eos-opaque-line>\n'
                    '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n'), (4, 0), None),
    "eos.strict.diff.both": ('--- base\n+++ other\n-   description West\n+   description East\n', (2, 0, 2, 0), None),
    "eos.strict.diff.boundary": (
        ('--- base\n+++ other\n-   description West\n+   description East\n-   description East\n'
         '+   description West\n'), (3, 0, 3, 0), None),
    "eos.strict.diff.context": (
        '--- base\n+++ other\n-   description West\n+   description East\n', (2, 0, 2, 0), None),
    "eos.strict.diff.new": (
        ('--- base\n+++ other\n-   description West\n+   description East\n'
         '+<UNVERIFIED:arista-eos-opaque-line>\n'), (1, 0, 2, 0), None),
    "eos.strict.diff.old": (
        ('--- base\n+++ other\n-   description West\n-<UNVERIFIED:arista-eos-opaque-line>\n'
         '+   description East\n'), (2, 0, 1, 0), None),
    "eos.strict.form.area-password": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.authentication-key": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.config-key": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.crypto-map": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.cvauth-key": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.fhrp": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.fhrp-text": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.hash": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.ikev2-psk": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.isis-password": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.key": (
        EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (3, 0), None),
    "eos.strict.form.key-octet-string": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.msdp-password": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.nhrp": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.ntp-key": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.one-word": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.ospfv3-ipsec": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.password": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.ppp": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.psk": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.psk-address": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.server-key": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.server-private": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.snmp-community-label": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.snmp-host": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.token": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.vtp": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.wpa-psk": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.bgp": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.chain": (
        EOS_VIEW + ('<UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
                    ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n'), (4, 0), None),
    "eos.strict.form.community": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.enable": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.free": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.hsrp": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.ike": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.isis": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.macsec": (
        EOS_VIEW + ('<UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
                    ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n'), (4, 0), None),
    "eos.strict.form.ospf": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.password-0": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.password-5": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.password-7": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.password-8": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.password-9": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.pem": (
        EOS_VIEW + ('<UNVERIFIED:arista-eos-opaque-line>\n{secret}\n  {secret}\n'
                    '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n'), (5, 0), None),
    "eos.strict.form.radius": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.secret-0": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.secret-5": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.secret-7": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.secret-8": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.secret-9": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.snmp-user": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.tacacs": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.log.hsrp": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.isakmp": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.key-wrap": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.neighbor": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.ospf": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.radius": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.snmp-host": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.snmp-user": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.tacacs": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.virtual-link": (EOS_HIDDEN_COMMAND, (1, 0), None),
    "eos.strict.log.command": (
        'Mar  4 05:06:07 {public} Cli: %PARSER-5-CFGLOG_LOGGEDCMD: <UNVERIFIED:log-body>\n', (1, 0), None),
    "eos.strict.log.failed": (
        'Mar  4 05:06:07 {public} Cli: %SEC_LOGIN-4-LOGIN_FAILED: <UNVERIFIED:log-body>\n', (1, 0), None),
    "eos.strict.stream.cuts": (
        EOS_VIEW.replace('\n', '\r\n') + (' <UNVERIFIED:arista-eos-opaque-line>\r\n'
                                          '<UNVERIFIED:arista-eos-opaque-line>\r\n!\r\nend\r\n'), (3, 0), None),
    "ios.standard.form.area-password-suffix": (
        IOS_TEXT + ' area-password {secret} authenticate snp validate\n!\nend\n', (1,), None),
    "ios.standard.form.authentication-key-words": (
        IOS_TEXT + ' ip ospf authentication-key 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.enable-words": (IOS_TEXT + 'enable secret 9 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.isis-password-suffix": (IOS_TEXT + ' isis password {secret} level-1\n!\nend\n', (1,), None),
    "ios.standard.form.key-string-words": (
        IOS_TEXT + 'key chain Links\n key 31\n  key-string 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.neighbor-password-words": (
        IOS_TEXT + ' neighbor 192.0.2.82 password 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.password-words": (IOS_TEXT + ' password 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.server-key-words": (IOS_TEXT + ' client 192.0.2.86 server-key 7 {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.token-words": (IOS_TEXT + 'token {secret}\n!\nend\n', (1,), None),
    "ios.standard.form.wpa-psk-words": (IOS_TEXT + ' wpa-psk ascii 0 {secret}\n!\nend\n', (1,), None),
    "ios.strict.form.area-password-suffix": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.authentication-key-words": (
        IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.enable-words": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.isis-password-suffix": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.key-string-words": (
        IOS_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
                    ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (4, 0), None),
    "ios.strict.form.neighbor-password-words": (
        IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.password-words": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.server-key-words": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.token-words": (IOS_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "ios.strict.form.wpa-psk-words": (IOS_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.standard.form.area-password-suffix": (
        XE_TEXT + ' area-password {secret} authenticate snp validate\n!\nend\n', (1,), None),
    "xe.standard.form.authentication-key-words": (
        XE_TEXT + ' ip ospf authentication-key 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.enable-words": (XE_TEXT + 'enable secret 9 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.isis-password-suffix": (XE_TEXT + ' isis password {secret} level-1\n!\nend\n', (1,), None),
    "xe.standard.form.key-string-words": (
        XE_TEXT + 'key chain Links\n key 31\n  key-string 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.neighbor-password-words": (
        XE_TEXT + ' neighbor 192.0.2.82 password 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.password-words": (XE_TEXT + ' password 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.server-key-words": (XE_TEXT + ' client 192.0.2.86 server-key 7 {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.token-words": (XE_TEXT + 'token {secret}\n!\nend\n', (1,), None),
    "xe.standard.form.wpa-psk-words": (XE_TEXT + ' security wpa psk set-key ascii 0 {secret}\n!\nend\n', (1,), None),
    "xe.strict.form.area-password-suffix": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.authentication-key-words": (
        XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.enable-words": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.isis-password-suffix": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.key-string-words": (
        XE_VIEW + ('<UNVERIFIED:cisco-ios-opaque-line>\n <UNVERIFIED:cisco-ios-opaque-line>\n'
                   ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n'), (4, 0), None),
    "xe.strict.form.neighbor-password-words": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.password-words": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.server-key-words": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.token-words": (XE_VIEW + '<UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "xe.strict.form.wpa-psk-words": (XE_VIEW + ' <UNVERIFIED:cisco-ios-opaque-line>\n!\nend\n', (2, 0), None),
    "nxos.standard.form.area-password-suffix": (
        NXOS_TEXT + '  area-password {secret} authenticate snp validate\n', (1,), None),
    "nxos.standard.form.authentication-key-suffix": (
        NXOS_TEXT + '  ip ospf authentication-key 7 {secret}\n', (1,), None),
    "nxos.standard.form.enable-suffix": (NXOS_TEXT + 'enable secret 9 {secret}\n', (1,), None),
    "nxos.standard.form.isis-password-suffix": (NXOS_TEXT + '  isis password {secret} level-1\n', (1,), None),
    "nxos.standard.form.key-string-suffix": (
        NXOS_TEXT + 'key chain Links\n  key 31\n    key-string 7 {secret}\n', (1,), None),
    "nxos.standard.form.neighbor-password-suffix": (
        NXOS_TEXT + '  neighbor 192.0.2.82 password 7 {secret}\n', (1,), None),
    "nxos.standard.form.password-suffix": (NXOS_TEXT + '  password 7 {secret}\n', (1,), None),
    "nxos.standard.form.server-key-suffix": (NXOS_TEXT + '  client 192.0.2.86 server-key 7 {secret}\n', (1,), None),
    "nxos.standard.form.token-words": (NXOS_TEXT + 'token {secret}\n', (1,), None),
    "nxos.standard.form.username-suffix": (NXOS_TEXT + 'username observer secret 9 {secret}\n', (1,), None),
    "nxos.standard.form.wpa-psk-suffix": (NXOS_TEXT + '  wpa-psk ascii 0 {secret}\n', (1,), None),
    "nxos.strict.form.area-password-suffix": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.authentication-key-suffix": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.enable-suffix": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.isis-password-suffix": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.key-string-suffix": (
        NXOS_VIEW + ('<UNVERIFIED:cisco-nxos-opaque-line>\n <UNVERIFIED:cisco-nxos-opaque-line>\n'
                     ' <UNVERIFIED:cisco-nxos-opaque-line>\n'), (4, 0), None),
    "nxos.strict.form.neighbor-password-suffix": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.password-suffix": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.server-key-suffix": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.token-words": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.username-suffix": (NXOS_VIEW + '<UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "nxos.strict.form.wpa-psk-suffix": (NXOS_VIEW + ' <UNVERIFIED:cisco-nxos-opaque-line>\n', (2, 0), None),
    "eos.standard.form.area-password-suffix": (
        EOS_TEXT + '   area-password {secret} authenticate snp validate\n!\nend\n', (1,), None),
    "eos.standard.form.authentication-key-suffix": (
        EOS_TEXT + '   ip ospf authentication-key 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.enable-suffix": (EOS_TEXT + 'enable secret 9 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.isis-password-suffix": (EOS_TEXT + '   isis password {secret} level-1\n!\nend\n', (1,), None),
    "eos.standard.form.key-string-suffix": (
        EOS_TEXT + 'key chain Links\n   key 31\n      key-string 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.neighbor-password-suffix": (
        EOS_TEXT + '   neighbor 192.0.2.82 password 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.password-suffix": (EOS_TEXT + '   password 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.server-key-suffix": (
        EOS_TEXT + '   client 192.0.2.86 server-key 7 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.token-words": (EOS_TEXT + 'token {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.username-suffix": (EOS_TEXT + 'username observer secret 9 {secret}\n!\nend\n', (1,), None),
    "eos.standard.form.wpa-psk-suffix": (EOS_TEXT + '   wpa-psk ascii 0 {secret}\n!\nend\n', (1,), None),
    "eos.strict.form.area-password-suffix": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.authentication-key-suffix": (
        EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.enable-suffix": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.isis-password-suffix": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.key-string-suffix": (
        EOS_VIEW + ('<UNVERIFIED:arista-eos-opaque-line>\n <UNVERIFIED:arista-eos-opaque-line>\n'
                    ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n'), (4, 0), None),
    "eos.strict.form.neighbor-password-suffix": (
        EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.password-suffix": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.server-key-suffix": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.token-words": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.username-suffix": (EOS_VIEW + '<UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
    "eos.strict.form.wpa-psk-suffix": (EOS_VIEW + ' <UNVERIFIED:arista-eos-opaque-line>\n!\nend\n', (2, 0), None),
}


def check(case_id, actual):
    template, counts, reason = EXPECTED[case_id]
    expected = template.format(public=PUBLIC, secret="<REDACTED>"), counts, reason
    # Do not echo a probe in a pytest diff, even when running this check alone.
    if actual != expected and _contains_value(_secret(case_id), repr(actual)):
        pytest.fail("Public text or counts changed and contain a probe fragment", pytrace=False)
    assert actual == expected


def _contains_value(value, text):
    return any(word[i:i + 6] in text for word in value.split() for i in range(len(word) - 5))


def _rule_forms(system):
    """The fixed names of all rules, each with the form whose public result depends on it, or None."""
    ios = system in ("ios", "xe")
    value = "-words" if ios else "-suffix"
    return {
        "enable": "enable" + value,
        "username": "two-words" if ios else "username-suffix",
        "snmp-community": "community",
        "snmp-community-label": "snmp-community-label",
        "snmp-host": "snmp-host",
        "aaa-server-key": "tacacs",
        "server-private": "server-private",
        "server-key": "server-key" + value,
        "config-key": "config-key",
        "macsec-key": {"nxos": "macsec-key", "eos": "macsec"}.get(system),
        "key": "key",
        "fhrp-md5": "hsrp" if ios else None,
        "fhrp-text": "fhrp-text",
        "key-string": "key-string" + value,
        "key-octet-string": "key-octet-string",
        "isis-key": "isis" if system == "eos" else "isis-key",
        "ikev2-psk": "ikev2-psk",
        "fhrp": "fhrp",
        "ntp-key": "ntp-key",
        "msdp-password": "msdp-password",
        "authentication-key": "authentication-key" + value,
        "message-digest-key": "ospf",
        "neighbor-password": "neighbor-password" + value,
        "password": "password" + value,
        "nhrp": "nhrp",
        "isakmp-key": "ike",
        "psk-address": "psk-address",
        "psk": "psk",
        "wpa-psk": "wpa-psk" + value,
        "isis-password": "isis-password-suffix",
        "area-password": "area-password-suffix",
        "token": "token-words",
        "cvauth-key": "cvauth-key",
    }


# The only rules that no input of the platform can tell apart from the rest of the table.
RULE_EXCEPTIONS = {
    ("ios", "macsec-key"): "The IOS dialect skips this rule and uses key instead.",
    ("xe", "macsec-key"): "The IOS dialect skips this rule and uses key instead.",
    ("nxos", "fhrp-md5"): "Without rest-of-line values, key-string masks the same single token.",
    ("eos", "fhrp-md5"): "Without rest-of-line values, key-string masks the same single token.",
}


def _rule_tables():
    # Both syntax modules use the shared rule table.
    return {sys.modules[module.command_spans.__module__] for module in _masker_modules()}


def _drop_rule(monkeypatch, label):
    for table in _rule_tables():
        def remaining(*args, _rules=table._rules):
            return tuple(rule for rule in _rules(*args) if rule[0] != label)

        monkeypatch.setattr(table, "_rules", remaining)


def _public_results(case_id):
    return list(_outputs(CASES[case_id], _secret(case_id), []))


@pytest.mark.parametrize("system", PLATFORMS)
def test_rule_names(system):
    names = _rule_forms(system)
    for table in _rule_tables():
        assert sorted(rule[0] for rule in table._rules()) == sorted(names)
    assert {(system, label) for label, form in names.items() if form is None} == {
        key for key in RULE_EXCEPTIONS if key[0] == system}


@pytest.mark.parametrize("system,label", [
    (system, label) for system in PLATFORMS for label, form in _rule_forms(system).items() if form])
def test_rule_is_needed(system, label, monkeypatch):
    case_id = f"{system}.standard.form.{_rule_forms(system)[label]}"
    before = _public_results(case_id)
    _drop_rule(monkeypatch, label)
    # Do not let pytest print the results: without the rule they contain the probe.
    changed = _public_results(case_id) != before
    assert changed, f"{case_id} does not depend on the rule {label}"


@pytest.mark.parametrize("system,label", RULE_EXCEPTIONS)
def test_rule_exception_holds(system, label, monkeypatch):
    cases = [case_id for case_id, case in CASES.items()
             if (case.system, case.mode, case.group) == (system, "standard", "form")]
    before = {case_id: _public_results(case_id) for case_id in cases}
    _drop_rule(monkeypatch, label)
    changed = [case_id for case_id in cases if _public_results(case_id) != before[case_id]]
    assert changed == [], "Name the case in _rule_forms and remove the exception"


@pytest.mark.parametrize("case_id", CASES)
def test_value_is_gone(case_id):
    value = _secret(case_id)
    trace = []
    try:
        for label, actual in _outputs(CASES[case_id], value, trace):
            trace.append(repr((label, actual)))
    except Exception as exc:
        trace.append(repr((str(exc), exc, vars(exc))))
        if not _contains_value(value, "\n".join(trace)):
            raise
    if _contains_value(value, "\n".join(trace)):
        pytest.fail("A six-character part of the probe reached a public result or diagnostic", pytrace=False)


@pytest.mark.parametrize("case_id", CASES)
def test_public_text_stays(case_id):
    results = list(_outputs(CASES[case_id], _secret(case_id), []))
    assert results
    if CASES[case_id].group == "stream":
        assert [label for label, _ in results] == ["whole", "1", "7", "value", "utf8", "crlf"]
    for label, actual in results:
        check(case_id, actual)
    assert EXPECTED.keys() <= CASES.keys()
