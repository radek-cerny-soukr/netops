"""Reference inputs for Core and Fortinet configuration handling.

CASES defines the inputs and call_k invokes Core or the Fortinet plugin.
The results in fixtures/k_parity/configuration1.json come from the Helper
configuration module with the backup password fix and documentation addresses.
A refusal records the original ValueError message for comparison with Core.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

from support.k_parity import dec, enc, plain

HERE = Path(__file__).resolve().parents[1]
PIN = HERE / "fixtures" / "k_parity" / "configuration1.json"
STATUS = HERE.parents[1] / "netops-core" / "tests" / "fixtures" / "fortios-identity" / "80f-status.txt"
HEX = "0123456789abcdef" * 4
MARK = re.compile(r"<REDACTED:credential#[1-9][0-9]*>")


def _cases():
    status = STATUS.read_text(encoding="utf-8").replace("Hostname: SSS00SSS00000001", "Hostname: host01")
    disable = "Virtual domain configuration: disable"
    cases = {}
    cases["quote_open"] = [("",), ('"abc',), ('"abc"',), ('a "b\\" c',), ("it's",), ('x \\" y',), ('"a" "b',)]
    cases["closing_quote"] = [('say "hi" now', '"', 0), ('say \\"hi" now', '"', 0), ("a'b'c", "'", 2),
                              ("none", '"', 0), ('"x\\', '"', 1), ('"a\\\\"', '"', 1)]
    cases["credential_headers"] = [
        ("Authorization: Bearer abc",), ("Proxy-Authorization: Basic Zm9v",),
        ("Warning: Proxy-Authorization: Basic Zm9v",), ('"Authorization: Bearer x" "X-Site: branch-7"',),
        ("(Authorization: x)",), ("hdr=Authorization: tok",), ("X-Api-Key: k1   ",), ("Cookie: a=b",),
        ("X-Auth-Token: z",), ("Content-Type: text/plain",), ("Authorization:",), ("'Authorization: Bearer q' next",),
        ("plain text",), ("Set-Cookie: sid=1; Path=/",), ("<b>Authorization: x</b>",), ('Authorization: Bearer "abc',),
        ("",), ("[Cookie: a=b] and Authorization: z",), ("x-api-key: a; Cookie: b",), ("Authorization: Basic",),
    ]
    cases["header_value_continues"] = [("Authorization", ""), ("authorization", "Bearer"), ("Proxy-Authorization", "basic"),
                                       ("Cookie", "bearer"), ("Authorization", "Bearer abc"), ("X-Api-Key", "")]
    cases["cli_secret_positions"] = [
        (["set", "password", "x"], ["password"]), (["set", "password", "ENC", "abc"], ["password"]),
        (["execute", "ssh-options", "password", "x"], ["password", "passwd"]),
        (["diagnose", "test", "authserver", "ldap", "srv", "user", "pw"], []),
        (["diag", "test", "authserver", "ldap", "srv", "user"], []),
        (["execute", "backup", "config", "ftp", "file", "192.0.2.1", "user", "pw"], []),
        (["exec", "restore", "image", "scp", "f", "h", "u"], []),
        (["diagnose", "debug", "black-box", "upload", "k", "sftp", "192.0.2.1", "user", "pw", "x"], []),
        (["diagnose", "debug", "black-box", "upload", "k", "sftp", "h", "u"], []),
        ([], ["password"]), (["PASSWORD"], ["password"]), (["get", "system", "status"], ["password"]),
    ]
    cases["json_secrets"] = [
        ('{"password": "abc", "x": 1}',), ('{"Token":"t\\"q","routing_key" : "k"}',), ('{"api-key": ""}',),
        ('{"client_secret":"s","service_key":"a\\\\b"}',), ("no json here",), ('"passwd": "x" "secret": "y"',),
    ]
    cases["published_userinfo"] = [("<REDACTED:credential#1>",), ("user:<REDACTED:credential#2>",), ("<redacted-secret>",),
                                   ("user:pw",), ("",), ("a:<redacted-secret>",), ("<REDACTED:credential#0>",)]
    cases["quoted_value"] = [("abc",), ("a b",), ("",), ("p@ss/w.rd:1%+*-_",), ('q"uote',), ("tab\t",), ("č",), ("a\\b",)]
    cases["public_value"] = [
        (["abc"], []), ([], []), (["ENC", "x"], []), (["ENC"], []), (["x", "y"], ["zzz"]), (["has-zzz-in"], ["zzz"]),
        (["has-zzz-in"], [""]), (["-----BEGIN CERTIFICATE-----"], []), (["$apr1$x"], []),
        (["$9$x"], []), (["a", "ENC"], []), (["$2y$10$x"], []),
    ]
    paths = [("system snmp community",), ("switch-controller snmp-community",),
             ("switch-controller managed-switch", "snmp-community"), ("wireless-controller snmp", "community")]
    cases["snmp_credential"] = (
        [(prefix + path, field) for path in paths for prefix in ((), ("global",), ("vdom",))
         for field in ("name", "community", "status")] +
        [(prefix + ("system health-check",), field) for prefix in ((), ("global",), ("vdom",))
         for field in ("community", "name")] +
        [(("system admin",), "name"), (("system admin",), "community"), (("system snmp user",), "name"),
         (("system snmp sysinfo",), "community"), (("system health-check",), "status"),
         (("system snmp community", "hosts"), "name"), (("system snmp community", "hosts"), "community"),
         (("global", "global", "system snmp community"), "name"), (("system snmp community", "global"), "name"),
         (("vpn ipsec phase1-interface",), "name"), (("firewall address",), "name"), ((), "name"), ((), "community"),
         (("global",), "name"), (("wireless-controller snmp",), "community"), (("switch-controller managed-switch",), "name"),
         (("system SNMP community",), "name")])
    cases["masked_value"] = [(["ENC", "abc"],), (["abc"],), (["ENC"],), ([],), (["a", "b"],)]
    cases["stored_words"] = [
        ("abc",), ('"a b"',), ('"a b" c',), ('"a  b"',), ("ENC <REDACTED:credential#1>",), ("<REDACTED:credential#1>",),
        ("a  b",), ('"unterminated',), ('"a"b',), ("x/y.z:1",), ('"\\u00e9"',), ('""',), ("a b c",), ('"a"  "b"',),
        ("p@ss",), ("a,b",), ('"x\\ny"',),
    ]
    config = ("config system admin\nedit \"admin\"\n    set password ENC SH2abcdef\n    set comment hello\n"
              "    set trusthost1 192.0.2.0 255.255.255.0\nnext\nend\n")
    multi = ("config vpn ipsec phase1-interface\nedit \"a\"\n    set psksecret <REDACTED:credential#1>\n"
             "    set authpasswd plainpw\n    set x-token abc\nnext\nedit \"b\"\n    set psksecret tok\n"
             "    set comment <REDACTED:credential#2>\nnext\nend\n")
    cases["project_released"] = [
        (config, "fortios", False), (config, "fortiadc", False), (config, "fortinet", False), (config, "fortios", True),
        (multi, "fortios", False), ("no set lines\n", "fortios", False), (config, "fortios", None),
        ("config x\n    set password <REDACTED:credential#05>\n", "fortios", False),
        ('config a\n    set password "a b"\n    set secret x y\n    set key ENC abc\n    set token\n', "fortios", False),
        ("    set password p1\n    set password <REDACTED:credential#3>\n    set password p2\n", "fortios", False),
        ("    set password  two spaces\n    set name \"unterminated\n", "fortios", False),
    ]
    cases["require_single_vdom"] = [
        (status,), (status.replace(disable, "Virtual domain configuration: enable"),),
        (status.replace(disable, "Virtual domain configuration: multiple"),),
        (status.replace(disable, ""),), (status + "Version: FortiGate-80F v8.0.3,build0253,261125 (GA.F)\n",),
        (status.replace("FortiGate-80F", "FortiAnalyzer"),), (status.replace("\n", "\n\x01", 1),),
        (status.replace("Version:", "Release:"),), (status + "�",), (None,), ("x" * 70000,), ("",),
        (status.replace("FortiGate-80F", "FortiWiFi-60E"),),
        (status.replace(disable, "virtual   domain  configuration: disable"),),
    ]
    cases["snapshot_profile"] = [
        ("fortios-minimal-4", "fortios"), ("fortios-minimal-4", "fortiadc"), ("fortios-full-3:" + HEX, "fortios"),
        ("fortios-full-1:" + HEX, "fortios"), ("fortios-full-2:" + HEX, "fortios"), ("fortios-full-4:" + HEX, "fortios"),
        ("fortiadc-full-3:" + HEX, "fortiadc"), ("fortiadc-full-3:" + HEX, "fortios"), ("fortios-full-3:" + HEX[:-1], "fortios"),
        ("fortios-full-3:" + HEX.upper(), "fortios"), (None, "fortios"), (3, "fortiadc"), ("fortios-minimal-4", "linux"),
        ("fortios-full-3:" + HEX + "\n", "fortios"), ("fortiadc-minimal-4", "fortiadc"),
    ]
    cases["profile_redaction_version"] = [
        ("fortios", "fortios-minimal-4"), ("fortios", "fortios-full-3:" + HEX), ("fortios", "fortios-full-1:" + HEX),
        ("fortiadc", "fortiadc-full-3:" + HEX), ("fortiadc", "fortios-full-3:" + HEX), ("fortios", None),
        ("fortiadc", "fortiadc-full-2:" + HEX), ("fortiadc", 3),
    ]
    cases["require"] = [(platform, ssh, permission, grant)
                        for platform, ssh in (("fortios", "fortinet"), ("fortinet", "fortinet"), ("fortiadc", "fortiadc"),
                                              ("fortiadc", "fortinet"), ("fortios", "fortiadc"), ("linux", "fortinet"))
                        for permission in ("read", "compare")
                        for grant in (["read"], ["compare"], ["read", "compare"], [], None)]
    cases["scope"] = [(platform, ssh) for platform in ("fortios", "fortiadc") for ssh in ("fortinet", "fortiadc", "linux")]
    cases["redaction_tag"] = [("k" * 32, []), ("k" * 32, ["a"]), ("k" * 32, ["a", "b"]), ("j" * 32, ["a", "b"]),
                              ("k" * 32, ["é", ""])]
    # (key, secrets the stored tag was made of or None, secrets of the call, whether the response chain keeps the text)
    cases["snapshot_redaction_current"] = [
        ("k" * 32, ["a"], ["a"], True), ("k" * 32, ["a"], ["b"], True), ("k" * 32, ["a"], ["b"], False),
        ("k" * 32, None, ["a"], True), ("k" * 32, None, ["a"], False), ("k" * 32, ["a"], ["a"], False),
    ]
    cases["content_digest"] = [("text", "str"), ("", "str"), ("é", "str"), ("a\nb\n", "content"), ("", "content"),
                               ("x" * 70000, "content")]
    cases["snapshot"] = [(0, [], False), (3, [["a", 1], ["b", "x"]], True)]
    return cases


CASES = _cases()


def result(function, *args):
    """The value in JSON form, or a ValueError as ``["error", text]``; any other exception is a defect and propagates."""
    try:
        return ["value", plain(function(*args))]
    except ValueError as error:
        return ["error", str(error)]


# Security fix B1 (1.0.24): the positional passwords of `execute backup|restore ...` by protocol (FortiOS CLI reference
# 7.6/8.0). The original of 1.0.23 took protocol + 4 for every protocol, so the backup password of tftp stayed readable.
# These are NOT parity cases (the original differs on the TFTP, USB and the second FTP/SFTP password); the expectations
# are literal. Synthetic values.
B1_CASES = [
    # (command, indexes of the secrets)
    ("execute backup config tftp fg.conf 192.0.2.1 DemoBackupPass", [6]),
    ("execute backup config tftp fg.conf 192.0.2.1", []),
    ("exec backup config tftp fg.conf 192.0.2.1 DemoBackupPass", [6]),
    ("EXECUTE BACKUP CONFIG TFTP fg.conf 192.0.2.1 DemoBackupPass", [6]),
    ("execute backup full-config tftp fg.conf 192.0.2.1 DemoBackupPass", [6]),
    ("execute backup full-config tftp fg.conf 192.0.2.1", []),
    ("execute backup obfuscated-full-config tftp fg.conf 192.0.2.1 DemoBackupPass", [6]),
    ("execute backup yaml-config tftp fg.conf 192.0.2.1 DemoBackupPass", [6]),
    ("execute restore config tftp fg.conf 192.0.2.1 DemoBackupPass", [6]),
    ("execute restore config tftp fg.conf 192.0.2.1", []),
    ("execute restore script tftp s.txt 192.0.2.1 DemoBackupPass", [6]),
    ("execute restore image tftp fw.out 192.0.2.1", []),
    ("execute backup disk log tftp 192.0.2.1 log-name", []),
    ("execute backup disk log ftp 192.0.2.1 demo-user DemoLoginPass log-name", [7]),
    ("execute backup memory alllogs ftp 192.0.2.1:21 demo-user DemoLoginPass", [7]),
    ("execute backup config ftp fg.conf 192.0.2.1 demo-user DemoLoginPass", [7]),
    ("execute backup config ftp fg.conf 192.0.2.1:21 demo-user DemoLoginPass DemoBackupPass", [7, 8]),
    ("execute backup full-config ftp fg.conf 192.0.2.1 demo-user DemoLoginPass DemoBackupPass", [7, 8]),
    ("execute restore config ftp fg.conf 192.0.2.1 demo-user DemoLoginPass DemoBackupPass", [7, 8]),
    ("execute backup config ftp fg.conf 192.0.2.1", []),
    ("execute backup config sftp fg.conf 192.0.2.1 demo-user DemoLoginPass", [7]),
    ("execute backup config sftp fg.conf 192.0.2.1:22 demo-user DemoLoginPass DemoBackupPass", [7, 8]),
    ("execute backup full-config sftp fg.conf 192.0.2.1 demo-user DemoLoginPass DemoBackupPass", [7, 8]),
    ("execute restore image ftp fw.out 192.0.2.1 demo-user DemoLoginPass", [7]),
    ("execute restore script scp s.txt 192.0.2.1 demo-user DemoLoginPass", [7]),
    ("execute backup config usb fg.conf DemoBackupPass", [5]),
    ("execute backup full-config usb fg.conf DemoBackupPass", [5]),
    ("execute backup config usb fg.conf", []),
    ("execute restore config usb fg.conf DemoBackupPass", [5]),
    ("execute backup config usb-mode DemoBackupPass", [4]),
    ("execute backup config usb-mode", []),
    ("execute restore image usb fw.out", []),
]


def _auth(ssh, grant):
    seen = []
    inventory = {} if grant is None else {"config_access": tuple(grant)}
    return SimpleNamespace(ssh_platform=ssh, read_inventory=inventory, port=22,
                           require_tcp_port=lambda value: seen.append(value)), seen


def _scope_auth(ssh):
    return SimpleNamespace(ssh_platform=ssh, alias="a", host="h", port=22, login="u", host_key_fingerprint="f",
                           credential_kind="k", secret="s",
                           configuration_limits=SimpleNamespace(identity=lambda: ("limits",)))


def credential_header(name):
    """A test double of the role service `HelperConfiguration.credential_header`."""
    name = name.lower()
    return name in ("authorization", "proxy-authorization", "x-api-key", "cookie", "set-cookie") or name.endswith("-token")


def credential_attribute(field, values):
    """A test double of the role service `HelperConfiguration.credential_attribute`."""
    from netops_core import credential_attributes
    if values and values[0] == "ENC" and len(values) > 1:
        values = values[1:]
    if any(MARK.fullmatch(value) for value in values):
        return False
    return credential_attributes.attribute_masked(field, list(values), fortinet=True)


def _mask():
    return "<M>"


def _counter():
    count = [0]

    def mask():
        count[0] += 1
        return "<C%d>" % count[0]
    return mask


def _content(module, text):
    builder = module.ContentBuilder(10 ** 7)
    for start in range(0, len(text), 65536):
        builder.add(text[start:start + 65536])
    return builder.finish()


def _chain(same, marker, calls):
    """A response chain that keeps the text (returns it) or changes it, and records its inputs."""
    def response_content(content, secrets, profile=None):
        calls.append([list(secrets), profile])
        return content if same else object()
    return response_content


def _snapshot_summary(module, content_module, args):
    rest, metadata, filtered = args
    text = _content(content_module, "abc\n")
    meta = tuple((key, tuple(value) if isinstance(value, list) else value) for key, value in metadata)
    shot = module.Snapshot(("s",), text, content_module.HiddenRecords(), 1.5, rest, "all", ("7.6.8", "123"),
                           "fortios-minimal-4", metadata=meta, filtered=("f", text) if filtered else None)
    return {"memory_rest": shot.memory_bytes - sys.getsizeof(shot),
            "fields": [shot.include_defaults, shot.historical, shot.redaction_tag, shot.origin, shot.captured_at,
                       shot.started_at, shot.redaction_version, shot.disclosure_at_capture, shot.redacted_count,
                       shot.metadata == meta]}


def call_k(name, args):
    """The result of the unit in Core or the plugin, in JSON form."""
    from netops_core import config_snapshot as snap, formats
    from netops_core.disclosure import config_text as text
    from netops_core.plugins.ft.disclosure import config_profile as ft
    args = list(args)
    if name == "quote_open":
        return result(text.quote_open, *args)
    if name == "closing_quote":
        return result(text.closing_quote, *args)
    if name == "credential_headers":
        return result(lambda line: text.credential_headers(line, credential_header), *args)
    if name == "header_value_continues":
        return result(ft.header_value_continues, *args)
    if name == "cli_secret_positions":
        return result(lambda words, names: sorted(ft.cli_secret_positions(words, set(names))), *args)
    if name == "json_secrets":
        return result(lambda value: text.mask_json_secrets(value, _mask), *args)
    if name == "published_userinfo":
        return result(text.published_userinfo, *args)
    if name == "quoted_value":
        return result(text.quoted_value, *args)
    if name == "public_value":
        return result(ft.public_value, *args)
    if name == "snmp_credential":
        return result(lambda context, field: ft.snmp_credential(tuple(context), field), *args)
    if name == "masked_value":
        return result(lambda values: ft.masked_value(values, _counter()), *args)
    if name == "stored_words":
        return result(ft.stored_words, *args)
    if name == "project_released":
        return result(lambda value, platform, released: ft.project_released(
            value, platform, released=released, credential_attribute=credential_attribute), *args)
    if name == "require_single_vdom":
        return result(ft.require_single_vdom, *args)
    if name == "snapshot_profile":
        return result(ft.snapshot_profile, *args)
    if name == "profile_redaction_version":
        return result(ft.profile_redaction_version, *args)
    if name == "require":
        platform, ssh, permission, grant = args

        def go():
            auth, seen = _auth(ssh, grant)
            ft.require(auth, platform, permission)
            return seen
        return result(go)
    if name == "scope":
        platform, ssh = args
        return result(lambda: ft.check_scope(_scope_auth(ssh), platform) or "ok")
    if name == "redaction_tag":
        key, secrets = args
        return result(lambda: snap.redaction_tag(key.encode(), secrets).hex())
    if name == "snapshot_redaction_current":
        key, tagged, secrets, same = args
        calls, marker = [], object()
        tag = None if tagged is None else snap.redaction_tag(key.encode(), tagged)
        shot = SimpleNamespace(redaction_tag=tag, text=marker, profile="p")
        value = snap.snapshot_redaction_current(shot, secrets, key=key.encode(),
                                                response_content=_chain(same, marker, calls))
        return ["value", value, calls]
    if name == "content_digest":
        value, kind = args
        return result(lambda: snap.content_digest(value if kind == "str" else _content(formats, value)))
    if name == "snapshot":
        return result(lambda: _snapshot_summary(snap, formats, args))
    raise KeyError(name)


def pinned():
    return {name: [(tuple(dec(case["in"])), case["out"]) for case in cases]
            for name, cases in json.loads(PIN.read_text(encoding="utf-8")).items()}
