"""FortiOS and FortiADC configuration reads mask only secret values (W6, docs/security/secret-classes.md).

The captures are real fixtures of the repository: the anonymized FortiGate 60F 7.6.8 `show` export
(tests/v1/fixtures/fortios_60f_7_6_8_show.conf), real FortiGate 80F show fragments (VLAN interfaces, managed
switch ports, the 8.0.3 LLDP profile) and the FortiADC-KVM 7.6.7 full-configuration projection. Synthetic secret
values (never real ones) are added in blocks of the device syntax. The end-to-end tests run the client request
through the Proxy, the Helper server, engine and configuration with a fake SSH transport; only the device is fake.
"""
from __future__ import annotations

from dataclasses import replace
import importlib
import json
from pathlib import Path
import re
import shlex

import pytest

from netops_core.secret_classes import SECRET_CLASS_REDACTION_VERSION
from netops_helper import config_fortiadc, config_fortios, configuration, engine
from test_config_diff_ios_family import SPECS, _call, _engine_auth, _ok, env  # noqa: F401 (pytest fixture)
from test_config_history_fortios import STATUS, fortios_spec  # noqa: F401 (pytest fixture)
from test_secret_canaries import canary_forms

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[2]
REAL = HERE / "fixtures" / "real" / "fortinet"
FG60F = REPOSITORY / "tests/v1/fixtures/fortios_60f_7_6_8_show.conf"
VLANS = REAL / "fortigate80f_8.0.2_build0251/captures_20261110/vlan_config.txt"
PORTS = REAL / "fortigate80f_8.0.2_build0251/captures_20261110/managed_ports_config.txt"
LLDP = REAL / "fortigate80f_8.0.3_build0253/lldp_profile_full.txt"
ADC = HERE / "fixtures" / "fortiadc_adc_health"
FIRMWARE_768 = ("FortiGate-60F", "7.6.8", "3744")
FIRMWARE_802 = ("FortiGate-80F", "8.0.2", "0251")

# Synthetic secret values, one per syntax form (none is a real credential).
SECRETS = {
    "admin-password": "KcW6AdminHashSyntheticValueQv",
    "snmp-community": "KcW6CommunitySyntheticValueQv",
    "snmp-auth": "KcW6SnmpAuthSyntheticValueQv",
    "snmp-priv": "KcW6SnmpPrivSyntheticValueQv",
    "psk": "KcW6PskSyntheticValueQv",
    "radius": "KcW6RadiusSyntheticValueQv",
    "bgp": "KcW6BgpSyntheticValueQv",
    "ospf": "KcW6OspfKeySyntheticValueQv",
    "api-key": "KcW6ApiKeySyntheticValueQv",
    "header": "KcW6HeaderSyntheticValueQv",
    "url-token": "KcW6UrlTokenSyntheticValueQv",
    "url-password": "KcW6UrlPassSyntheticValueQv",
    "body": "KcW6BodySyntheticValueQv",
    "custom-command": "KcW6SwitchPassSyntheticValueQv",
    "script": "KcW6ScriptEncSyntheticValueQv",
    "pem": "KcW6PrivateKeySyntheticValueQv",
    "unlisted": "KcW6UnlistedSyntheticValueQv",
    "known": "KcW6KnownTargetSyntheticValueQv",
}

SECRET_BLOCK = f'''config system admin
    edit "w6-operator"
        set accprofile "prof_admin"
        set password ENC {SECRETS["admin-password"]}
        set comments "SNMP community mgmt VLAN 20"
    next
end
config system snmp community
    edit 1
        set name "{SECRETS["snmp-community"]}"
        config hosts
            edit 1
                set ip 192.0.2.61 255.255.255.255
            next
        end
    next
end
config system snmp user
    edit "w6-snmp-user"
        set notify-hosts 192.0.2.62
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd ENC {SECRETS["snmp-auth"]}
        set priv-proto aes256
        set priv-pwd ENC {SECRETS["snmp-priv"]}
    next
end
config vpn ipsec phase1-interface
    edit "w6-branch-vpn"
        set interface "wan1"
        set remote-gw 198.51.100.7
        set psksecret ENC {SECRETS["psk"]}
        set comments "branch office tunnel"
    next
end
config user radius
    edit "w6-radius"
        set server "192.0.2.50"
        set secret ENC {SECRETS["radius"]}
    next
end
config router bgp
    set as 65010
    set router-id 192.0.2.1
    config neighbor
        edit "192.0.2.2"
            set remote-as 65020
            set password ENC {SECRETS["bgp"]}
        next
    end
end
config router ospf
    config ospf-interface
        edit "w6-ospf"
            set interface "wan1"
            set authentication md5
            set auth-keychain "W6-OSPF-KC"
            set authentication-key ENC {SECRETS["ospf"]}
        next
    end
end
config system automation-action
    edit "w6-webhook"
        set action-type webhook
        set uri "https://hooks.example.net/notify?channel=noc&token={SECRETS["url-token"]}"
        set http-body "{{\\"status\\": \\"%%log.msg%%\\", \\"password\\": \\"{SECRETS["body"]}\\"}}"
        config http-headers
            edit 1
                set key "Authorization"
                set value "Bearer {SECRETS["header"]}"
            next
            edit 2
                set key "X-Site"
                set value "branch-7"
            next
        end
    next
    edit "w6-script"
        set action-type cli-script
        set script "config system admin
edit w6-script-admin
set password ENC {SECRETS["script"]}
next
end"
    next
end
config switch-controller custom-command
    edit "w6-switch-vlan"
        set command "config system admin%0a edit admin%0a set password {SECRETS["custom-command"]}%0a next%0aend%0a"
    next
end
config system external-resource
    edit "w6-feed"
        set resource "https://feeds:{SECRETS["url-password"]}@feeds.example.net/blocklist.txt"
        set refresh-rate 15
    next
end
config vpn certificate local
    edit "w6-cert"
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
{SECRETS["pem"]}
-----END ENCRYPTED PRIVATE KEY-----"
        set comments "branch certificate"
    next
end
config llm server
    edit "w6-assistant"
        set server-address "198.51.100.80"
        set api-key {SECRETS["unlisted"]}
    next
end
config firewall address
    edit "w6-printer-{SECRETS["known"]}"
        set subnet 192.0.2.77 255.255.255.255
    next
end
'''

# Network facts of the same blocks: names, addresses, labels, the SNMP host, comments and the key-chain name.
FACTS = ("w6-operator", "prof_admin", "SNMP community mgmt VLAN 20", "192.0.2.61 255.255.255.255",
         "w6-snmp-user", "192.0.2.62", "sha256", "aes256", "w6-branch-vpn", "198.51.100.7", "branch office tunnel",
         "w6-radius", "192.0.2.50", "65010", "192.0.2.2", "65020", "w6-ospf", "W6-OSPF-KC", "md5",
         "w6-webhook", "https://hooks.example.net/notify?channel=noc&token=", "Authorization", "Bearer ", "X-Site",
         "branch-7", "w6-script", "w6-script-admin", "w6-switch-vlan", "edit admin", "w6-feed",
         "feeds.example.net/blocklist.txt", "https://<REDACTED:credential#", "w6-cert", "branch certificate", "w6-assistant",
         "198.51.100.80", "192.0.2.77 255.255.255.255", "%%log.msg%%")


def _policy(firmware=FIRMWARE_768):
    return config_fortios.policy_for(firmware)


def _capture(text, *, policy=None, secrets=()):
    redactor = configuration.StreamRedactor(secrets, "all", policy=policy or _policy())
    try:
        redactor.feed(text.encode())
        content, hidden, count = redactor.finish()
        summary = redactor.summary()
    finally:
        redactor.close()
    assert not len(hidden)
    return content.page(0, content.total)[0], count, summary


def _leaks(text, value):
    encoded = text.encode()
    return [form for form, needle in canary_forms(value) if needle and needle in encoded]


def _base():
    return FG60F.read_text()


# ---------------------------------------------------------------------------------------------------------------
# Network facts: every public value of the real captures is published
# ---------------------------------------------------------------------------------------------------------------

def _logical(text):
    """The logical lines of a capture: a quoted value can span physical lines."""
    pending = []
    for raw in text.splitlines():
        if not pending and (not raw.strip() or raw.lstrip().startswith("#")):
            continue
        pending.append(raw)
        try:
            words = shlex.split("\n".join(pending))
        except ValueError:
            continue
        pending = []
        yield words


def _records(text):
    """(context, field, values) of every set line of a FortiOS capture, with the config path as context."""
    stack, found = [], []
    for words in _logical(text):
        if words[0] == "config":
            stack.append(("config", " ".join(words[1:])))
        elif words[0] == "edit":
            stack.append(("edit", words[1]))
        elif words[0] in ("next", "end"):
            stack.pop()
        elif words[0] == "set":
            context = tuple(value for kind, value in stack if kind == "config")
            found.append((context, words[1], words[2:]))
    return found


def test_every_value_of_the_real_60f_capture_is_published_except_secret_fields():
    text = _base()
    policy = _policy()
    public, count, summary = _capture(text, policy=policy)
    secret = [(context, field, values) for context, field, values in _records(text)
              if policy.secret((context, field)) or configuration._snmp_credential(context, field)]
    # The anonymized export keeps 26 secret fields (each a fixture-value-N); every one is a field of the policy.
    assert (("system admin",), "password") in [(context, field) for context, field, _ in secret]
    assert all((context, field) in policy.secret_fields or configuration._snmp_credential(context, field)
               or (field in policy.secret_names and (context, field) not in policy.public_fields)
               for context, field, _ in secret)
    hidden = {value for _, _, values in secret for value in values}
    tokens = {token for words in _logical(text) for token in words[1:] if "\n" not in token}
    missing = sorted(token for token in tokens if token not in public and token not in hidden)
    assert not missing, missing[:20]
    # Whole values only: fixture-value-292 is a prefix of the public fixture-value-2920.
    assert not [value for value in hidden if re.search(re.escape(value) + r'(?![0-9A-Za-z_-])', public)]
    assert count == len(secret) and summary["credential_redactions"] == len(secret)
    assert summary["unverified_count"] == summary["unsupported_format_count"] == 0
    assert "<UNVERIFIED" not in public
    # Policy, interface and address names stay (the fixture anonymizes them as fixture-value-N).
    assert 'edit fixture-value-7051' in public and 'set srcaddr fixture-value-7056' in public


@pytest.mark.parametrize("path", [VLANS, PORTS, LLDP], ids=lambda path: path.name)
def test_real_80f_fragments_are_returned_unchanged(path):
    text = path.read_text()
    text = text[text.index("config "):]
    public, count, _ = _capture(text, policy=_policy(FIRMWARE_802))
    assert count == 0

    assert list(_logical(public)) == list(_logical(text))


def test_unlisted_lldp_fields_of_a_newer_build_are_published():
    # 8.0.3 build0253: fields of the LLDP profile that the 8.0.2 policy does not list.
    block = ('config switch-controller lldp-profile\n    edit "w6-lldp"\n        set 802.1-tlvs port-vlan-id\n'
             '        set 802.3-tlvs max-frame-size power-negotiation\n        set med-tlvs network-policy\n'
             '        set w6-future-field "lldp-fact-1"\n    next\nend\n')
    public, count, summary = _capture(block, policy=_policy(("FortiGate-80F", "8.0.3", "0253")))
    assert count == 0 and summary["unverified_count"] == 0
    for fact in ("802.1-tlvs port-vlan-id", "802.3-tlvs max-frame-size power-negotiation", "lldp-fact-1"):
        assert fact in public


# ---------------------------------------------------------------------------------------------------------------
# Secret classes: only the value is masked, the label, ENC and the rest of the line stay
# ---------------------------------------------------------------------------------------------------------------

def test_secret_values_of_the_real_capture_are_masked_and_the_facts_stay():
    public, count, summary = _capture(_base() + SECRET_BLOCK, secrets=(SECRETS["known"],))
    leaked = {name: _leaks(public, value) for name, value in SECRETS.items() if _leaks(public, value)}
    assert not leaked, leaked
    missing = [fact for fact in FACTS if fact not in public]
    assert not missing, missing
    lines = public.splitlines()
    for expected in ("set password ENC <REDACTED:credential#", "set name <REDACTED:credential#",
                     "set auth-pwd ENC <REDACTED:credential#", "set priv-pwd ENC <REDACTED:credential#",
                     "set psksecret ENC <REDACTED:credential#", "set secret ENC <REDACTED:credential#",
                     "set authentication-key ENC <REDACTED:credential#", "set api-key <REDACTED:credential#"):
        assert any(line.strip().startswith(expected) for line in lines), expected
    # The Bearer scheme and the other header stay; the private key armor stays around the masked body.
    assert "Bearer <REDACTED:credential#" in public and "set value branch-7" in public
    # A private key is a secret field: its whole value (the armored key) is masked.
    assert any(line.strip().startswith("set private-key <REDACTED:credential#") for line in lines)
    assert '\\"password\\": \\"<REDACTED:credential#' in public
    assert "edit w6-printer-<REDACTED:credential#" not in public  # a known secret masks the value it is in
    assert "<UNVERIFIED" not in public and summary["unverified_count"] == 0
    assert count == summary["credential_redactions"] or count <= summary["credential_redactions"]


def test_the_snmp_community_is_the_set_name_value_not_the_edit_number():
    block = 'config system snmp community\n    edit 7\n        set name "KcW6OnlyCommunitySyntheticValueQv"\n        set status enable\n    next\nend\n'
    public, _, _ = _capture(block)
    assert "edit 7" in public and "set status enable" in public
    assert "KcW6OnlyCommunitySyntheticValueQv" not in public and "set name <REDACTED:credential#1>" in public


def test_fortiadc_secret_values_are_masked_and_the_facts_stay():
    policy = config_fortiadc.policy_for(config_fortiadc.SUPPORTED)
    capture = configuration.StreamRedactor((), "all", policy=policy)
    normalizer = config_fortiadc.Normalizer(capture.feed, capture.maximum)
    block = ('config system snmp community\n  edit 1\n    set name "KcW6AdcCommunitySyntheticValueQv"\n'
             '    config host\n      edit 1\n        set ip 192.0.2.63/32\n      next\n    end\n  next\nend\n'
             'config system snmp user\n  edit "netops-ro"\n    set auth-pwd ENC KcW6AdcAuthSyntheticValueQv\n'
             '    set priv-pwd ENC KcW6AdcPrivSyntheticValueQv\n    set auth-proto sha256\n  next\nend\n'
             'config load-balance content-rewriting\n  edit "w6-rewrite"\n    set action-type request\n'
             '    set header-value "Cookie: session=KcW6AdcCookieSyntheticValueQv"\n  next\n'
             '  edit "w6-rewrite-2"\n    set header-value "X-Branch: branch-7"\n  next\nend\n'
             'config user radius\n  edit "w6-adc-radius"\n    set server 192.0.2.51\n'
             '    set secret ENC KcW6AdcRadiusSyntheticValueQv\n  next\nend\n')
    try:
        normalizer.feed((ADC / "full-projection.out").read_text().replace(
            "config load-balance persistence\n", block + "config load-balance persistence\n", 1).encode())
        normalizer.finish()
        content, _, count = capture.finish()
    finally:
        capture.close()
    public = content.page(0, content.total)[0]
    for value in ("KcW6AdcCommunitySyntheticValueQv", "KcW6AdcAuthSyntheticValueQv", "KcW6AdcPrivSyntheticValueQv", "KcW6AdcCookieSyntheticValueQv", "KcW6AdcRadiusSyntheticValueQv"):
        assert not _leaks(public, value), value
    for fact in ("192.0.2.63/32", "netops-ro", "sha256", "w6-rewrite", "Cookie: <REDACTED:credential#",
                 "X-Branch: branch-7", "w6-adc-radius", "192.0.2.51", "LB_PERSIS_SRC_ADDR",
                 "set priv-pwd ENC <REDACTED:credential#"):
        assert fact in public, fact
    assert "<UNVERIFIED" not in public and count == 5


# ---------------------------------------------------------------------------------------------------------------
# Redaction version and the identifiers of version 1
# ---------------------------------------------------------------------------------------------------------------

def test_policies_name_version_2_and_keep_the_version_1_identifiers_readable():
    policy = _policy()
    assert policy.redaction_version == SECRET_CLASS_REDACTION_VERSION == 2
    assert policy.identifier.startswith("fortios-full-3:")
    assert config_fortios.policy_for(FIRMWARE_768, backup=True) is policy
    legacy = config_fortios.legacy_identifier(FIRMWARE_768)
    assert legacy.startswith("fortios-full-2:") and legacy != config_fortios.legacy_identifier(FIRMWARE_768, backup=True)
    assert config_fortios.readable_identifiers(FIRMWARE_768) == {
        policy.identifier, legacy, config_fortios.predecessor_identifier(FIRMWARE_768)}
    assert configuration.profile_redaction_version("fortios", policy.identifier) == 2
    assert configuration.profile_redaction_version("fortios", legacy) == 1
    assert configuration.profile_redaction_version("fortios", configuration.PROFILE) == 1
    adc = config_fortiadc.policy_for(config_fortiadc.SUPPORTED)
    assert adc.identifier.startswith("fortiadc-full-3:")
    assert len(config_fortiadc.readable_identifiers(config_fortiadc.SUPPORTED)) == 2
    # The default capture (no firmware identity) uses the newest tested policy.
    assert config_fortios.default_policy() is config_fortios.policy_for(FIRMWARE_802)


def test_policy_secret_names_are_exact_names_never_parts_of_names():
    policy = _policy()
    for name in ("password", "psksecret", "api-key", "auth-pwd", "priv-pwd", "token", "secret"):
        assert policy.secret((("w6 future-table",), name))
    for name in ("auth-keychain", "keychain", "key-id", "public-key", "ssh-public-key1", "rekey", "gtk-rekey",
                 "password-expire", "passwd-time", "fortitoken", "token-url", "key", "name", "community"):
        assert not policy.secret((("w6 future-table",), name)), name
    # A listed public field keeps its classification although its name is a secret name elsewhere.
    assert (("user group",), "password") in policy.public_fields and not policy.secret((("user group",), "password"))


# ---------------------------------------------------------------------------------------------------------------
# End to end: Proxy -> Helper server -> engine -> configuration, fake SSH transport
# ---------------------------------------------------------------------------------------------------------------

def _read(env, **options):
    arguments = {"target": "router-b", "platform": "fortios", "section": "all", "include_all": True,
                 "limit": 48000, **options}
    return _call(env, "config_read", arguments)


def _all_pages(env, first, **options):
    pages, data = [first["untrusted_device_output"]], first
    while data["next_offset"] is not None:
        data = _ok(_read(env, snapshot_id=first["snapshot_id"], offset=data["next_offset"],
                         content_sha256=first["content_sha256"], **options))
        pages.append(data["untrusted_device_output"])
    return "".join(pages)


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
@pytest.mark.parametrize("redaction", [None, "full"])
def test_config_read_returns_the_real_capture_with_only_secret_values_masked(fortios_spec, env, redaction):
    env["spec"]["command"] = "show"
    env["wire"].config = _base() + SECRET_BLOCK.replace(SECRETS["known"], env["spec"]["b_secret"])
    options = {} if redaction is None else {"redaction": redaction}
    first = _ok(_read(env, **options))
    text = _all_pages(env, first, **options)
    assert first["redaction"] == "full" and first["redaction_version"] == 2
    assert first["redaction_profile"] == config_fortios.policy_for(FIRMWARE_768).identifier
    assert first["unverified_count"] == 0 and "schema-fields-unverified" not in first["visibility_limitations"]
    reply = json.dumps(first)
    for name, value in {**SECRETS, "known": env["spec"]["b_secret"]}.items():
        assert not _leaks(text, value) and not _leaks(reply, value), name
    # Names, addresses, policies and interfaces of the real capture and of the added blocks reach the client.
    for fact in ("fixture-value-7051", "fixture-value-7056", "fixture-value-59", "192.0.2.61 255.255.255.255",
                 "w6-branch-vpn", "198.51.100.7", "w6-radius", "192.0.2.50", "192.0.2.2", "W6-OSPF-KC",
                 "w6-webhook", "hooks.example.net", "w6-switch-vlan", "198.51.100.80", "192.0.2.77"):
        assert fact in text, fact
    stored = configuration._SNAPSHOTS[first["snapshot_id"]]
    assert stored.redaction_version == 2 and stored.text.sha256 == first["content_sha256"]


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_config_diff_names_the_version_and_refuses_another_version(fortios_spec, env):
    env["spec"]["command"] = "show"
    base_config = _base() + SECRET_BLOCK
    env["wire"].config = base_config
    first = _ok(_read(env))
    env["wire"].config = base_config.replace('set remote-gw 198.51.100.7', 'set remote-gw 198.51.100.9').replace(
        SECRETS["psk"], "KcW6PskRotatedSyntheticValueQv")
    second = _ok(_read(env))
    diff = _call(env, "config_diff", {"target": "router-b", "platform": "fortios",
                                      "base_snapshot": first["snapshot_id"], "other_snapshot": second["snapshot_id"]})
    data = _ok(diff)
    assert data["redaction_version"] == 2
    assert data["base_capture"]["redaction_version"] == data["other_capture"]["redaction_version"] == 2
    lines = data["untrusted_device_output"].splitlines()
    assert "-    set remote-gw 198.51.100.7" in lines and "+    set remote-gw 198.51.100.9" in lines
    assert not _leaks(json.dumps(data), "KcW6PskRotatedSyntheticValueQv") and not _leaks(json.dumps(data), SECRETS["psk"])
    # A record of version 1 (written before 1.0.18) is never compared with a record of version 2.
    stored = configuration._SNAPSHOTS[first["snapshot_id"]]
    configuration._SNAPSHOTS[first["snapshot_id"]] = replace(stored, redaction_version=1)
    configuration._DIFFS.clear()
    refused = _call(env, "config_diff", {"target": "router-b", "platform": "fortios",
                                         "base_snapshot": first["snapshot_id"],
                                         "other_snapshot": second["snapshot_id"]})
    payload = refused["structuredContent"]
    assert refused["isError"] is True and payload["ok"] is False
    assert payload["error_code"] == "redaction_version_changed"
    assert payload["error"] == configuration.REDACTION_VERSION_CHANGED
    assert "restart_offset" not in payload and "untrusted_device_output" not in payload


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_a_saved_record_of_version_1_stays_readable_and_is_refused_for_comparison(
        fortios_spec, env, tmp_path, monkeypatch):
    history = tmp_path / "history"
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(history))
    env["spec"]["command"] = "show"
    env["wire"].config = _base()
    first = _ok(_read(env))
    second = _ok(_read(env))
    assert first["history_retained"] and second["history_retained"]
    saved = {json.loads(path.read_text())["snapshot_id"]: path for path in history.glob("*/*.json")}
    record = json.loads(saved[first["snapshot_id"]].read_text())
    assert record["redaction_version"] == 2 and record["profile"] == first["redaction_profile"]
    # Rewrite the first record as 1.0.17 wrote it: the version 1 profile and no redaction_version field.
    stored = configuration._SNAPSHOTS[first["snapshot_id"]]
    legacy = replace(stored, profile=config_fortios.legacy_identifier(FIRMWARE_768), redaction_version=1)
    record.pop("redaction_version")
    record["profile"] = legacy.profile
    path = saved[first["snapshot_id"]]
    path.unlink()
    (path.parent / f"{first['snapshot_id']}-{configuration._history_shape(legacy)}.json").write_text(
        json.dumps(record, separators=(",", ":")))
    (path.parent / f"{first['snapshot_id']}-{configuration._history_shape(legacy)}.json").chmod(0o600)
    configuration._SNAPSHOTS.clear()
    configuration._DIFFS.clear()
    # Readable: paged as stored, with its own profile and version.
    page = _ok(_read(env, snapshot_id=first["snapshot_id"], limit=256))
    assert page["redaction_version"] == 1 and page["redaction_profile"] == legacy.profile
    refused = _call(env, "config_diff", {"target": "router-b", "platform": "fortios",
                                         "base_snapshot": first["snapshot_id"],
                                         "other_snapshot": second["snapshot_id"]})
    assert refused["isError"] is True
    assert refused["structuredContent"]["error_code"] == "redaction_version_changed"


# ---------------------------------------------------------------------------------------------------------------
# Free formats keep the configuration context of their lines (review sanit-w6, 1) and the SNMP community of every
# community table (review sanit-w6, non-blocking)
# ---------------------------------------------------------------------------------------------------------------

FREE_SECRETS = {
    "command-community": "KcW6FreeCommunitySyntheticValueQv",
    "command-tacacs": "KcW6FreeTacacsSyntheticValueQv",
    "command-ntp": "KcW6FreeNtpSyntheticValueQv",
    "script-community": "KcW6ScriptCommunitySyntheticValueQv",
    "script-tacacs": "KcW6ScriptTacacsSyntheticValueQv",
    "script-radius": "KcW6ScriptRadiusSyntheticValueQv",
}
FREE_BLOCK = f'''config switch-controller custom-command
    edit "w6-snmp-command"
        set command "config system snmp community%0a edit 1%0a set name {FREE_SECRETS["command-community"]}%0a set status enable%0a next%0aend%0aconfig user tacacs+%0a edit w6-tacacs%0a set server 192.0.2.81%0a set key {FREE_SECRETS["command-tacacs"]}%0a next%0aend%0aconfig system ntp%0a config ntpserver%0a edit 1%0a set server 192.0.2.82%0a set key {FREE_SECRETS["command-ntp"]}%0a next%0a end%0aend%0a"
    next
end
config system auto-script
    edit "w6-profile-script"
        set interval 300
        set script "diagnose sys profile step
config system snmp community
edit 2
set name {FREE_SECRETS["script-community"]}
next
end
config user tacacs+
edit w6-script-tacacs
set key ENC {FREE_SECRETS["script-tacacs"]}
next
end
config user radius
edit w6-script-radius
set secret {FREE_SECRETS["script-radius"]}
next
end"
    next
end
'''
FREE_FACTS = ("w6-snmp-command", "config system snmp community%0a edit 1%0a set name <REDACTED:credential#",
              "set status enable", "edit w6-tacacs", "192.0.2.81", "set key <REDACTED:credential#", "192.0.2.82",
              "w6-profile-script", "diagnose sys profile step", "edit w6-script-tacacs",
              "set key ENC <REDACTED:credential#", "edit w6-script-radius")


def test_free_formats_mask_the_community_and_the_keys_of_their_own_context():
    public, _, summary = _capture(FREE_BLOCK)
    leaked = {name: _leaks(public, value) for name, value in FREE_SECRETS.items() if _leaks(public, value)}
    assert not leaked, leaked
    missing = [fact for fact in FREE_FACTS if fact not in public]
    assert not missing, missing
    assert "<UNVERIFIED" not in public and summary["unverified_count"] == 0


def test_a_name_outside_an_snmp_community_and_a_key_outside_a_secret_table_stay_in_a_free_format():
    block = ('config switch-controller custom-command\n    edit "w6-names"\n'
             '        set command "config system interface%0a edit port7%0a set name w6-port-alias%0a next%0aend%0a'
             'config system snmp community%0a edit 1%0a config hosts%0a edit 1%0a set name w6-host-name%0a next%0a'
             ' end%0a next%0aend%0aconfig firewall address%0a edit w6-key-address%0a set key w6-not-a-secret%0a'
             ' next%0aend%0a"\n    next\nend\n')
    public, _, _ = _capture(block)
    for fact in ("set name w6-port-alias", "set name w6-host-name", "set key w6-not-a-secret"):
        assert fact in public, fact
    assert "<REDACTED" not in public


# W13 doplnění: the userinfo of a URL ends at the RFC 3986 authority (netops_core.secret_classes.URL_USERINFO, §83).
# The host, port and a query with "@" are network facts; only the token or the password is hidden.
URL_AUTHORITY_CASES = [
    ("https://hooks.example.test?to=ops@example.org", "https://hooks.example.test?to=ops@example.org", ()),
    ("https://hooks.example.test:8443?to=ops@example.org", "https://hooks.example.test:8443?to=ops@example.org", ()),
    ("https://T0KEN@hooks.example.test?to=ops@example.org", "@hooks.example.test?to=ops@example.org", ("T0KEN",)),
    ("https://user:pa?ss#1@host/notify", "@host/notify", ("user:pa", "pa?ss#1", "pa?ss", "ss#1")),
    # w13-dopl-r2 (1): the whole userinfo is masked, as in Admin and Auditor: a key with an empty password
    # (curl -u KEY:) and a token in the place of the user stay hidden
    ("https://sk_live_W13CANARY:@api.example.test/v1", "@api.example.test/v1", ("sk_live_W13CANARY",)),
    ("https://ghp_W13TOKEN:x-oauth-basic@github.com/org/repo", "@github.com/org/repo",
     ("ghp_W13TOKEN", "x-oauth-basic")),
    # the public text of FortiOS Admin passes these rules again: its placeholder is not masked a second time
    ("https://<redacted-secret>@hooks.example.test/notify", "https://<redacted-secret>@hooks.example.test/notify", ()),
]


@pytest.mark.parametrize(("url", "kept", "hidden"), URL_AUTHORITY_CASES)
def test_url_userinfo_ends_at_the_rfc_3986_authority(url, kept, hidden):
    masked, changed = configuration.StreamRedactor((), "all")._mask_text(url)
    assert kept in masked and changed == bool(hidden), masked
    assert not [value for value in hidden if value in masked], masked
    if hidden:
        assert re.search(r"://<REDACTED:credential#[0-9]+>@(?:hooks\.example\.test\?|host/|api\.example\.test/|"
                         r"github\.com/)", masked), masked
    block = ('config system automation-action\n    edit "w13-hook"\n        set action-type webhook\n'
             '        set uri "%s"\n    next\nend\nconfig system external-resource\n    edit "w13-feed"\n'
             '        set resource "%s"\n    next\nend\n' % (url, url))
    public, _, _ = _capture(block)
    assert public.count(kept) == 2, public
    assert not [value for value in hidden if _leaks(public, value)], public


def test_url_userinfo_canaries_with_an_empty_password_or_a_token_as_user_stay_hidden():
    """w13-dopl-r2 (1): the userinfo canaries through the whole capture, in a URL field, a description, an HTTP body
    and a script; the host and the path stay."""
    key, token = "sk_live_W13R2UserinfoCanaryQv", "ghp_W13R2UserinfoTokenCanaryQv"
    first, second = "https://%s:@api.example.test/v1" % key, "https://%s:x-oauth-basic@github.com/org/repo" % token
    block = ('config system automation-action\n    edit "w13r2-hook"\n        set action-type webhook\n'
             '        set uri "%s"\n        set http-body "{\\"next\\": \\"%s\\"}"\n'
             '        set description "mirror %s"\n    next\nend\n'
             'config system external-resource\n    edit "w13r2-feed"\n        set resource "%s"\n    next\nend\n'
             % (first, second, second, first))
    public, _, _ = _capture(block)
    assert not _leaks(public, key) and not _leaks(public, token), public
    assert public.count("@api.example.test/v1") == 2 and public.count("@github.com/org/repo") == 2, public
    assert "x-oauth-basic" not in public


# W13 doplnění: a credential header after a prefix of its line is masked; the prefix and the header name stay.
@pytest.mark.parametrize(("line", "public"), [
    ("Warning: Proxy-Authorization: Basic dzEzLXByZWZpeA==", "Warning: Proxy-Authorization: Basic <REDACTED:credential#1>"),
    ("Warning: Authorization: Bearer w13-prefixed-token", "Warning: Authorization: Bearer <REDACTED:credential#1>"),
    ("Warning: Cookie: session=w13-prefixed-cookie", "Warning: Cookie: <REDACTED:credential#1>"),
    ("Warning: X-Site: branch-7", "Warning: X-Site: branch-7"),
    ("Proxy-Authorization: Basic dzEzLXdob2xl", "Proxy-Authorization: Basic <REDACTED:credential#1>"),
])
def test_a_credential_header_after_a_prefix_is_masked(line, public):
    assert configuration.StreamRedactor((), "all")._mask_text(line)[0] == public
    assert configuration.StreamRedactor((), "all")._mask_text(line + "\n" + line)[0] == public + "\n" + public.replace(
        "#1>", "#2>")


# w13-dopl-r2 (2): the value of a credential header on the next line (a multi-line description, a diagnostic, an
# obs-fold) is masked; the prefix, the header name, the scheme and the next header stay.
HEADER_CONTINUATIONS = [
    ("Warning: Proxy-Authorization:\n Basic dzEzLWNhbmFyeQ==", "Warning: Proxy-Authorization:\n Basic <REDACTED:credential#"),
    ("Warning: Proxy-Authorization: Basic\n dzEzLWNhbmFyeQ==",
     "Warning: Proxy-Authorization: Basic\n <REDACTED:credential#"),
    ("Warning: Proxy-Authorization:\nBasic dzEzLWNhbmFyeQ==", "Warning: Proxy-Authorization:\nBasic <REDACTED:credential#"),
    ("Proxy-Authorization: Basic\n dzEzLWNhbmFyeQ==\n  dzEzLWZvbGQ=\nX-Site: branch-7",
     "Proxy-Authorization: Basic\n <REDACTED:credential#"),
    ("Cookie:\n\tsession=w13r2-cookie-canary", "Cookie:\n\t<REDACTED:credential#"),
]


@pytest.mark.parametrize(("value", "public"), HEADER_CONTINUATIONS)
def test_a_credential_header_value_on_the_next_line_is_masked(value, public):
    masked, changed = configuration.StreamRedactor((), "all")._mask_text(value)
    assert masked.startswith(public) and changed, masked
    for field, section in (("comments", "firewall address"), ("http-body", "system automation-action")):
        block = 'config %s\n    edit "w13r2"\n        set %s "%s"\n    next\nend\n' % (section, field, value)
        text, _, _ = _capture(block)
        for canary in ("dzEzLWNhbmFyeQ==", "w13-canary", "dzEzLWZvbGQ=", "w13-fold", "w13r2-cookie-canary"):
            assert not _leaks(text, canary), (canary, text)
        # the capture prints the value as a JSON string (json.dumps)
        assert json.dumps(public)[:-1] in text, text
        assert "X-Site: branch-7" in text if "X-Site" in value else True


def test_a_header_without_a_value_masks_nothing_else():
    """A credential header whose value ends the text, and a header line after it, stay as printed."""
    redactor = configuration.StreamRedactor((), "all")
    for text in ("Proxy-Authorization: Basic", "Authorization:\nX-Site: branch-7", "Cookie:\n\nX-Site: branch-7"):
        assert redactor._mask_text(text) == (text, False)


@pytest.mark.parametrize(("line", "public"), [
    ("hdr=Authorization: Bearer w13r2-eq-token", "hdr=Authorization: Bearer <REDACTED:credential#1>"),
    ("<b>Authorization: Bearer w13r2-tag-token", "<b>Authorization: Bearer <REDACTED:credential#1>"),
    ('"Authorization: Bearer w13r2-list-token" "X-Site: branch-7"',
     '"Authorization: Bearer <REDACTED:credential#1>" "X-Site: branch-7"'),
    ("hook failed (Cookie: session=w13r2-bracket-cookie)", "hook failed (Cookie: <REDACTED:credential#1>)"),
    # a masked value of Admin's public text is not masked again
    ("Warning: Authorization: Bearer <redacted-secret>", "Warning: Authorization: Bearer <redacted-secret>"),
])
def test_a_credential_header_name_after_any_non_token_character_is_masked(line, public):
    """w13-dopl-r2 (3): the header name follows no token character; a quoted or bracketed value ends at its quote or
    bracket, so the next item of the list stays."""
    assert configuration.StreamRedactor((), "all")._mask_text(line)[0] == public


@pytest.mark.parametrize("prefix", ["Warning: ", "hdr=", ""])
def test_a_credential_header_after_a_prefix_is_masked_through_the_capture(prefix):
    """w13-dopl-r2 (3): the header after a prefix end to end: a free-format field (http-body), an automation-action
    header list (headers) and a multi-line description of a capture; the prefix and the header name stay."""
    value = prefix + "Proxy-Authorization: Basic dzEzcjItY2FwdHVyZQ=="
    block = ('config system automation-action\n    edit "w13r2-prefix"\n        set action-type webhook\n'
             '        set http-body "%s"\n        set headers "%s" "X-Site: branch-7"\n'
             '        set description "first line\n%s"\n    next\nend\n' % (value, value, value))
    public, _, _ = _capture(block)
    for canary in ("dzEzcjItY2FwdHVyZQ==", "w13r2-capture"):
        assert not _leaks(public, canary), (canary, public)
    assert public.count(prefix + "Proxy-Authorization: Basic <REDACTED:credential#") == 3, public
    assert "X-Site: branch-7" in public


def test_a_multi_line_value_masks_enc_values_of_its_command_lines():
    block = ('config system automation-action\n    edit "w6-notes"\n        set description "pasted lines\n'
             'config user tacacs+\nedit t1\nset key ENC KcW6PastedEncSyntheticValueQv\nnext\nend"\n    next\nend\n')
    public, _, _ = _capture(block)
    assert not _leaks(public, "KcW6PastedEncSyntheticValueQv")
    assert "ENC <REDACTED:credential#" in public and "pasted lines" in public


SNMP_TABLES_BLOCK = '''config switch-controller snmp-community
    edit 1
        set name "KcW6SwitchCommunitySyntheticValueQv"
        set status enable
    next
end
config switch-controller managed-switch
    edit "S124EP-W6"
        set description "w6 access switch"
        config snmp-community
            edit 1
                set name "KcW6ManagedCommunitySyntheticValueQv"
                config hosts
                    edit 1
                        set ip 192.0.2.91 255.255.255.255
                    next
                end
            next
        end
    next
end
config wireless-controller snmp
    set contact-info "w6 noc"
    config community
        edit 1
            set name "KcW6WirelessCommunitySyntheticValueQv"
            set status enable
        next
    end
end
'''


def test_every_snmp_community_table_masks_its_set_name():
    assert configuration._SNMP_COMMUNITY_PATHS == {
        ("system snmp community",), ("switch-controller snmp-community",),
        ("switch-controller managed-switch", "snmp-community"), ("wireless-controller snmp", "community")}
    public, _, _ = _capture(SNMP_TABLES_BLOCK)
    for value in ("KcW6SwitchCommunitySyntheticValueQv", "KcW6ManagedCommunitySyntheticValueQv",
                  "KcW6WirelessCommunitySyntheticValueQv"):
        assert not _leaks(public, value), value
    assert public.count("set name <REDACTED:credential#") == 3
    for fact in ("S124EP-W6", "w6 access switch", "192.0.2.91 255.255.255.255", "w6 noc", "set status enable"):
        assert fact in public, fact
    # The same tables in a free format (a custom command) mask the same values.
    command = SNMP_TABLES_BLOCK.replace("\n", "%0a").replace('"', "")
    free, _, _ = _capture('config switch-controller custom-command\n    edit "w6-tables"\n        set command "'
                          + command + '"\n    next\nend\n')
    for value in ("KcW6SwitchCommunitySyntheticValueQv", "KcW6ManagedCommunitySyntheticValueQv",
                  "KcW6WirelessCommunitySyntheticValueQv"):
        assert not _leaks(free, value), value
    assert "S124EP-W6" in free and "192.0.2.91 255.255.255.255" in free


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_config_read_masks_secrets_of_a_custom_command_and_an_unparsed_auto_script(fortios_spec, env):
    env["spec"]["command"] = "show"
    env["wire"].config = _base() + FREE_BLOCK
    first = _ok(_read(env))
    text = _all_pages(env, first)
    reply = json.dumps(first)
    stored = configuration._SNAPSHOTS[first["snapshot_id"]]
    snapshot = stored.text.page(0, stored.text.total)[0]
    for name, value in FREE_SECRETS.items():
        assert not _leaks(text, value) and not _leaks(reply, value) and not _leaks(snapshot, value), name
    for fact in ("w6-snmp-command", "edit w6-tacacs", "192.0.2.81", "192.0.2.82", "diagnose sys profile step",
                 "edit w6-script-tacacs", "edit w6-script-radius"):
        assert fact in text, fact
    assert first["unverified_count"] == 0


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_config_read_keeps_vdom_wrappers_and_masks_only_embedded_secret_values(
        fortios_spec, env, tmp_path, monkeypatch):
    history = tmp_path / "history"
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(history))
    env["spec"]["command"] = "show"
    global_cli = (
        "config system snmp community\nedit 1\n"
        "set name SyntheticGlobalCommunity\nnext\nend"
    )
    vdom_cli = (
        "config vdom\nedit root\nconfig user tacacs+\nedit t1\n"
        "set server 192.0.2.83\nset key SyntheticVdomTacacsKey\nnext\nend\n"
        "config system ntp\nconfig ntpserver\nedit 1\n"
        "set server 192.0.2.84\nset key SyntheticVdomNtpKey\nnext\nend\nend\nnext\nend"
    )
    cli = "config global\n" + global_cli + "\n" + vdom_cli + "\nend"
    # The unsupported operational line forces the auto-script to use the free-text redactor.
    script = "diagnose sys profile step\n" + cli
    command = cli.replace("\n", "%0a")
    env["wire"].config = _base() + (
        f'config system auto-script\nedit r5-auto-script\nset script "{script}"\nnext\nend\n'
        f'config switch-controller custom-command\nedit r5-custom-command\nset command "{command}"\nnext\nend\n'
    )
    first = _ok(_read(env))
    stored = configuration._SNAPSHOTS[first["snapshot_id"]]
    (saved,) = history.glob("*/*.json")
    for output in (_all_pages(env, first), stored.text.page(0, stored.text.total)[0],
                   json.loads(saved.read_text())["text"]):
        output = output.split("edit r5-auto-script", 1)[1]
        for value in ("SyntheticGlobalCommunity", "SyntheticVdomTacacsKey", "SyntheticVdomNtpKey"):
            assert value not in output
        for line in ("config global", "config vdom", "edit root", "edit t1",
                     "set server 192.0.2.83", "set server 192.0.2.84"):
            assert line + "%0a" in output
            assert line + r"\n" in output
        assert output.count("set name <REDACTED:credential#") == 2
        assert output.count("set key <REDACTED:credential#") == 4


def _rewrite_saved(path, record, legacy):
    """Replace one retained record by ``record`` under the file name of the snapshot ``legacy``."""
    path.unlink()
    rewritten = path.parent / f"{record['snapshot_id']}-{configuration._history_shape(legacy)}.json"
    rewritten.write_text(json.dumps(record, separators=(",", ":")))
    rewritten.chmod(0o600)


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
@pytest.mark.parametrize("redaction", [None, "full"])
def test_a_saved_minimal_record_of_1_0_17_stays_readable_and_is_refused_for_comparison(
        fortios_spec, env, tmp_path, monkeypatch, redaction):
    # Review sanit-w6, 2: a record of the 1.0.17 minimal profile pages as stored (redaction-versions.md, rules 1, 3).
    history = tmp_path / "history"
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(history))
    env["spec"]["command"] = "show"
    env["wire"].config = _base()
    first = _ok(_read(env))
    second = _ok(_read(env))
    saved = {json.loads(path.read_text())["snapshot_id"]: path for path in history.glob("*/*.json")}
    record = json.loads(saved[first["snapshot_id"]].read_text())
    # Rewrite the first record as 1.0.17 wrote a minimal read: its profile, no metadata, no redaction_version.
    stored = configuration._SNAPSHOTS[first["snapshot_id"]]
    legacy = replace(stored, profile=configuration.PROFILE, redaction_version=1, metadata=())
    record.pop("redaction_version")
    record.update(profile=configuration.PROFILE, metadata={}, include_defaults=False)
    _rewrite_saved(saved[first["snapshot_id"]], record, legacy)
    configuration._SNAPSHOTS.clear()
    configuration._DIFFS.clear()
    options = {} if redaction is None else {"redaction": redaction}
    page = _ok(_read(env, snapshot_id=first["snapshot_id"], limit=256, **options))
    assert page["redaction_version"] == 1 and page["redaction_profile"] == configuration.PROFILE
    assert page["redaction"] == "minimal"
    assert page["content_sha256"] == record["content_sha256"]
    assert page["untrusted_device_output"] and record["text"].startswith(page["untrusted_device_output"])
    refused = _call(env, "config_diff", {"target": "router-b", "platform": "fortios",
                                         "base_snapshot": first["snapshot_id"],
                                         "other_snapshot": second["snapshot_id"]})
    assert refused["isError"] is True
    assert refused["structuredContent"]["error_code"] == "redaction_version_changed"
    with pytest.raises(engine.SnapshotIncomparable) as persist_refusal:
        engine._config_read(_engine_auth(env), "fortios", "all", True, snapshot_id=first["snapshot_id"], persist=True)
    assert persist_refusal.value.code == "redaction_version_changed"
    assert str(persist_refusal.value) == refused["structuredContent"]["error"]


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_minimal_redaction_is_refused_on_fortios_by_proxy_and_engine_and_full_is_unchanged(fortios_spec, env):
    # 1.0.19: proxy and engine apply one rule; full keeps working; the call never reaches the device.
    env["spec"]["command"] = "show"
    env["wire"].config = _base()
    first = _ok(_read(env))
    assert first["redaction"] == "full" and first["redaction_version"] == 2
    assert _ok(_read(env, redaction="full"))["redaction"] == "full"
    for platform in ("fortios", "fortinet"):
        response = _read(env, platform=platform, redaction="minimal")
        assert response["isError"] is True
        error = json.loads(response["content"][0]["text"])
        assert error["code"] == -32602 and error["data"]["field"] == "redaction"
        assert error["data"]["category"] == "redaction_profile_removed"
        assert env["bridge"].proxy.emitted["error"]["code"] == -32602
        assert "full" in error["data"]["hint"] and "alias" not in json.dumps(error)
    auth = _engine_auth(env)
    with pytest.raises(ValueError, match="redaction_profile_removed: .*redaction='full'"):
        engine.config_read(auth, "fortios", "all", True, redaction="minimal")
    with pytest.raises(ValueError, match="redaction_profile_removed"):
        engine.config_read(auth, "fortios", "all", True, snapshot_id=first["snapshot_id"], redaction="minimal")
    adc = _read(env, platform="fortiadc", redaction="minimal")
    adc = json.loads(adc["content"][0]["text"])
    assert adc["code"] == -32602 and adc["data"]["field"] == "redaction"
    assert adc["data"]["category"] == "invalid_params"


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_approving_a_new_baseline_over_a_version_1_baseline_rebases_the_comparison(
        fortios_spec, env, tmp_path, monkeypatch):
    # Review sanit-w6, non-blocking: the approval itself is never refused with redaction_version_changed.
    baselines = tmp_path / "baselines"
    monkeypatch.setenv("NETOPS_CONFIG_BASELINE_DIR", str(baselines))
    env["spec"]["command"] = "show"
    env["wire"].config = _base()
    first = _ok(_read(env))
    approve = {"target": "router-b", "platform": "fortios", "section": "all", "include_all": True,
               "approve_baseline": True}
    assert _ok(_call(env, "config_read", {**approve, "snapshot_id": first["snapshot_id"],
                                          "content_sha256": first["content_sha256"]}))["baseline_approved"] is True
    # Rewrite the approved baseline as 1.0.17 wrote it: the version 1 profile and no redaction_version field.
    (path,) = baselines.glob("*.json")
    record = json.loads(path.read_text())
    record.pop("redaction_version")
    record["profile"] = config_fortios.legacy_identifier(FIRMWARE_768)
    path.write_text(json.dumps(record, separators=(",", ":")))
    path.chmod(0o600)
    configuration._SNAPSHOTS.clear()
    configuration._DIFFS.clear()
    second = _ok(_read(env))
    diff = {"target": "router-b", "platform": "fortios", "base_snapshot": "baseline"}
    refused = _call(env, "config_diff", {**diff, "other_snapshot": second["snapshot_id"]})
    assert refused["isError"] is True
    assert refused["structuredContent"]["error_code"] == "redaction_version_changed"
    approved = _ok(_call(env, "config_read", {**approve, "snapshot_id": second["snapshot_id"],
                                              "content_sha256": second["content_sha256"]}))
    assert approved["baseline_approved"] is True and approved["baseline_snapshot"] == second["snapshot_id"]
    assert json.loads(path.read_text())["redaction_version"] == 2
    third = _ok(_read(env))
    data = _ok(_call(env, "config_diff", {**diff, "other_snapshot": third["snapshot_id"]}))
    assert data["identical"] is True and data["redaction_version"] == 2


def test_profile_redaction_version_names_every_adapter_and_survives_a_missing_one(monkeypatch):
    # Review sanit-w6, non-blocking: Fabric Engine is listed; an adapter that cannot be imported names no version.
    from netops_helper import config_fabric_engine_adapter
    assert configuration.profile_redaction_version("fabric_engine", "any") == \
        config_fabric_engine_adapter.REDACTION_VERSION == SECRET_CLASS_REDACTION_VERSION
    monkeypatch.setitem(configuration._VERSION_MODULES, "fabric_engine", ("config_missing_adapter_w6",
                                                                          "config_fabric_engine_adapter"))
    assert configuration.profile_redaction_version("fabric_engine", "any") == SECRET_CLASS_REDACTION_VERSION
    monkeypatch.setitem(configuration._VERSION_MODULES, "fabric_engine", ("config_missing_adapter_w6",))
    assert configuration.profile_redaction_version("fabric_engine", "any") == 1


@pytest.mark.parametrize("error", [ImportError("broken adapter"),
                                   ModuleNotFoundError("missing adapter dependency", name="adapter_dependency")])
def test_profile_redaction_version_propagates_an_adapter_import_failure(monkeypatch, error):
    def broken_import(name, package):
        assert name == ".config_fabric_engine_adapter"
        assert package == configuration.__package__
        raise error

    monkeypatch.setattr(importlib, "import_module", broken_import)
    with pytest.raises(type(error)) as refused:
        configuration.profile_redaction_version("fabric_engine", "any")
    assert refused.value is error


def test_the_refusal_of_another_redaction_version_advises_the_rebase():
    # Merge sanit-r3 + W6: the Cisco text of an earlier version must not replace the advice of the refusal.
    assert str(configuration.RedactionVersionChanged()) == configuration.REDACTION_VERSION_CHANGED
    assert "approve a new baseline" in configuration.REDACTION_VERSION_CHANGED
    assert "(config_snapshot_redaction_changed)" in configuration.EARLIER_REDACTION_VERSION
