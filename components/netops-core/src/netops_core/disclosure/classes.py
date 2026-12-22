"""Closed list of secret classes: the single source of truth of what NetOps may hide.

Version 2 contract (docs/security/secret-classes.md): NetOps hides only the *value* of a secret that
belongs to one of the classes below, on every path (MCP answer, page cache, the text behind
``content_sha256``, audit, saved snapshot, backup). Network information, protocol data and
every other fact that decides whether there is a network problem is returned unchanged: IP
and MAC addresses, host names, VLANs, BGP communities and route targets, VRF, policy and
key-chain names, complete log lines and subscriber identifiers (IMSI, ICCID, MSISDN). A user
name is masked only where it equals a known secret of the target (class ``known-target-secret``).
The name of a failed management login that is no account of the target is returned as its
stable pseudonym ``user#xxxxxxxx`` (``netops_core.disclosure.failed_logins``,
``netops_core.disclosure.pseudonyms``); a pseudonym is not a hidden secret value.

This module describes the secret classes and provides context for the redactors, tests
and redaction analysis. Every example value is the placeholder
``{secret}``; ``source`` names a test fixture with that shape or says ``synthetic``.
"""
from __future__ import annotations

from dataclasses import dataclass
import re

# Redaction scheme of the snapshots, page caches, content hashes and plans (docs/security/redaction-versions.md).
# 1: the response chain with the 1.0.8 floor, allowlist configuration captures and the Admin "redacted-v1" input.
# 2: secret classes only (this module); activated by the last package for all paths at once.
REDACTION_VERSION = 1
SECRET_CLASS_REDACTION_VERSION = 2
ADMIN_SNAPSHOT_INPUTS = {1: "redacted-v1", 2: "redacted-v2"}
# config_read: the former `minimal` profile is accepted as an alias of `full` from scheme 2 on.
REDACTION_ALIASES = {"minimal": "full"}

PLATFORMS = ("ios", "nxos", "eos", "exos", "junos", "fabric_engine", "fortios", "fortiadc", "ruckus", "linux",
             "arubaos-switch", "aos-cx", "asa", "huawei", "mikrotik", "wlc")
PLATFORM_NAMES = {
    "ios": "Cisco IOS / IOS XE", "nxos": "Cisco NX-OS", "eos": "Arista EOS",
    # must equal netops_core.platforms.long_name(); pinned by components/netops-core/tests/test_xt_names.py
    "exos": "Extreme Switch Engine (EXOS)", "junos": "Juniper Junos", "fabric_engine": "Extreme Fabric Engine (VOSS)",
    "fortios": "FortiOS / FortiSwitchOS", "fortiadc": "FortiADC", "ruckus": "Ruckus Unleashed / ZoneFlex",
    "linux": "Linux", "arubaos-switch": "ArubaOS-Switch", "aos-cx": "Aruba AOS-CX", "asa": "Cisco ASA",
    "huawei": "Huawei VRP", "mikrotik": "MikroTik RouterOS", "wlc": "Cisco WLC",
}


@dataclass(frozen=True)
class Syntax:
    platform: str
    form: str            # " / " separates lines; the placeholder {secret} is the secret value
    source: str = "synthetic"
    package: str = ""    # work package responsible for the syntax added ahead of its implementation


@dataclass(frozen=True)
class SecretClass:
    id: str
    title: str
    covers: str
    syntax: tuple[Syntax, ...]


def _s(platform, *forms, source="synthetic", package=""):
    return tuple(Syntax(platform, form, source, package) for form in forms)


_FX = "components/netops-{0}/tests/fixtures/{1}"

CLASSES: tuple[SecretClass, ...] = (
    SecretClass(
        "password-hash", "Password or password hash",
        "Cleartext passwords and their stored forms: crypt hashes $1$ $apr1$ $5$ $6$ $8$ $9$ (also Junos $9$), Cisco "
        "types 6 and 7, FortiOS/FortiADC ENC, EOS sha512, shadow fields, login and enable passwords.",
        _s("ios", "enable secret 9 {secret}", "username operator privilege 15 secret 9 {secret}",
           "username operator privilege 15 password 7 {secret}", " password 7 {secret}",
           source=_FX.format("admin", "ios_ios_access_control/iosv/admin-show-running-config__half-bound.txt"))
        + _s("nxos", "username admin password 5 {secret} role network-admin",
             source=_FX.format("admin", "nxos_9_3_12/show-running-config__baseline.txt"))
        + _s("eos", "username admin role network-admin secret sha512 {secret}", "enable password sha512 {secret}",
             source=_FX.format("admin", "eos_4_36_1F/show-running-config__baseline.txt"))
        + _s("exos", 'configure account admin encrypted "{secret}"', 'create account user operator encrypted "{secret}"',
             "configure account operator {secret}", "create account user operator {secret}")
        + _s("junos", 'set system root-authentication encrypted-password "{secret}"',
             'encrypted-password "{secret}"; ## SECRET-DATA',
             source=_FX.format("admin", "junos_junos_config/config_hierarchical_admin.out"))
        + _s("junos", 'set system login user operator authentication encrypted-password "{secret}"')
        + _s("fabric_engine", 'username "operator" password {secret}')
        + _s("fortios", "set password ENC {secret}", "set passwd ENC {secret}",
             source=_FX.format("auditor", "secret_canary.conf"))
        + _s("fortiadc", "set password ENC {secret}")
        + _s("ruckus", "  Password= {secret}", "  Admin Password= {secret}")
        # A bare Ruckus `Secret:` line names no RADIUS or AAA block on its own line, and the classifier sees only the
        # line (secret_at gives Ruckus text no section): the label is the generic `secret` of password-label. The
        # value stays masked; the RADIUS forms with their own label (`RADIUS Secret=`, `Shared Secret=`,
        # `RADIUS Key =`) stay aaa-shared-secret.
        + _s("ruckus", "  Secret: {secret}")
        + _s("linux", "operator:$6$rounds${secret}:20000:0:99999:7:::", "ExecStart=/usr/bin/app --password {secret}",
             "PASSWORD={secret}")
        + _s("linux", "operator:$apr1$salt${secret}", "alice@example.com:$apr1$Ab12Cd34${secret}",
             "  root:$6$salt${secret}:19000:0:99999:7:::"),
    ),
    SecretClass(
        "protocol-key", "Protocol authentication key",
        "Keys of routing protocols (OSPF, IS-IS, BGP, EIGRP, RIP), FHRP (HSRP, VRRP, GLBP), NTP, MACsec CAK and "
        "key-chain key-string. The key id, the key-chain name and the algorithm are not secrets.",
        _s("ios", "ntp authentication-key 1 md5 {secret} 7", " key-string 7 {secret}", " key-string {secret}",
           " ip ospf message-digest-key 1 md5 {secret}", " standby 1 authentication text {secret}",
           " standby 1 authentication md5 key-string {secret}", " neighbor 192.0.2.2 password 7 {secret}",
           " area-password {secret}", " domain-password {secret}",
           "key chain MKA-KC macsec / key 01 / key-string 7 {secret}",
           source=_FX.format("helper", "docs/cisco_xe/xe-health/hsrp_detail.out"))
        + _s("nxos", "ntp authentication-key 1 md5 {secret} 7", " ip ospf message-digest-key 1 md5 3 {secret}",
             "   key-string 7 {secret}", source=_FX.format("auditor", "rules/cisco-nxos.time.ntp-auth/negative.conf"))
        + _s("eos", "ntp authentication-key 1 md5 7 {secret}", "   ip ospf authentication-key 7 {secret}",
             "   neighbor 192.0.2.2 password 7 {secret}")
        + _s("exos", 'configure ntp key 1 md5 "{secret}"', 'configure ospf vlan v10 authentication encrypted md5 1 "{secret}"')
        + _s("ios", " key-string 6 {secret}", " neighbor 192.0.2.2 password 6 {secret}")
        + _s("nxos", "key chain MKA-KC macsec / key 1000 / key-octet-string 7 {secret} "
             "cryptographic-algorithm AES_256_CMAC")
        + _s("eos", "mac security / profile MKA-PROFILE / key 01 7 {secret}",
             "   isis authentication key 7 {secret} level-2", "router isis CORE / authentication key 0 {secret}")
        + _s("exos", 'configure bgp neighbor 192.0.2.2 password encrypted "{secret}"',
             'configure vrrp vlan v10 vrid 1 authentication simple-password "{secret}"')
        + _s("junos", "set system ntp authentication-key 10 value {secret}",
             'set protocols ospf area 0 interface ge-0/0/0.0 authentication md5 1 key "{secret}"',
             'set protocols bgp group ebgp authentication-key "{secret}"',
             source=_FX.format("auditor", "juniper-junos-taxonomy"))
        + _s("junos", 'set security macsec connectivity-association MKA-KC pre-shared-key cak "{secret}"')
        + _s("fabric_engine", "ntp authentication-key 1 {secret}", " ip ospf message-digest-key 1 md5 {secret}",
             " isis hello-auth type hmac-md5 key {secret}")
        + _s("fortios", "set md5-key ENC {secret}", "set key-string ENC {secret}",
             source=_FX.format("auditor", "rules/fortios.time.ntp-auth/negative.conf"))
        + _s("fortiadc", "config system time ntp / set key ENC {secret}")
        + _s("linux", "1 MD5 {secret}", "1 sha256 hex:{secret}", "1 M {secret}"),
    ),
    SecretClass(
        "snmp-community", "SNMP community",
        "SNMPv1/v2c community strings, also positional and table forms: snmp-server host … <community>, "
        "Community name/Index/SecurityName, show snmp host user in v1/v2c, NX-OS SecName and the first column "
        "of the community table, Switch Engine snmpv3 community index and name, Junos community and trap-group, FortiOS "
        "set name in an SNMP community block, a JSON object keyed by the community and the value of an SNMP "
        "AuthFail log line. BGP communities are not SNMP communities.",
        _s("ios", "snmp-server community {secret} RO 10", "snmp-server host 192.0.2.61 traps version 2c {secret}",
           "Community name: {secret}", "Community Index: {secret}", "Community SecurityName: {secret}",
           "user: {secret}   security model: v2c")
        + _s("nxos", "snmp-server community {secret} group network-operator", "{secret}  network-operator",
             "snmp-server host 192.0.2.61 traps version 2c {secret}",
             source=_FX.format("helper", "real/cisco_nxos/nx490_9.3.12/derived/snmp_community_known_canary.out"))
        + _s("eos", "snmp-server community {secret} ro", "snmp-server host 192.0.2.61 version 2c {secret}",
             "Community name: {secret}")
        + _s("exos", 'configure snmpv3 add community "{secret}" name "{secret}" user v1v2c_ro',
             "configure snmp add community readonly {secret}",
             "<Warn:SNMP.Master.AuthFail> SNMP Master Agent: Authentication failure, bad community name ({secret}) "
             "from 192.0.2.5",
             source=_FX.format("auditor", "rules/exos.time.no-sntp-client/positive.conf"))
        + _s("junos", "set snmp community {secret} authorization read-only", "community {secret} {",
             "set snmp trap-group {secret} targets 192.0.2.61",
             "snmp { community {secret} { authorization read-only; } }")
        + _s("arubaos-switch", 'snmp-server host 192.0.2.5 community "{secret}" trap-level all')
        + _s("aos-cx", "snmp-server host 192.0.2.5 trap version v2c community {secret}")
        + _s("asa", "snmp-server host inside 192.0.2.5 community {secret}")
        + _s("huawei", "snmp-agent target-host trap address udp-domain 192.0.2.5 community {secret}",
             "snmp-agent community read {secret}")
        + _s("mikrotik", "snmp community add name={secret}")
        + _s("wlc", "config snmp community create {secret}")
        + _s("fabric_engine", "snmp-server community {secret} index first secname readgrp",
             "snmp-server host 192.0.2.61 v2c {secret}")
        + _s("fortios", "config system snmp community / edit 1 / set name \"{secret}\"",
             "config switch-controller snmp-community / set name \"{secret}\"",
             source=_FX.format("admin", "fortios_7_6_8_secret_readback"))
        + _s("fortiadc", 'config system snmp community / edit 1 / set name "{secret}"',
             source=_FX.format("admin", "fortiadc_snmp"))
        + _s("ruckus", "  RO Community= {secret}", "  RW Community= {secret}", "  Trap Server community= {secret}")
        + _s("linux", "rocommunity {secret} 192.0.2.0/24", "rwcommunity6 {secret}", "com2sec readonly default {secret}"),
    ),
    SecretClass(
        "snmp-v3-key", "SNMPv3 authentication or privacy key",
        "SNMPv3 auth and priv passphrases and localized keys. The value follows the algorithm (any number of "
        "algorithm tokens: priv aes 256 <key>); the user name, group, engine id and algorithm stay visible.",
        _s("ios", "snmp-server user netops-ro NETOPS-RO v3 auth sha {secret} priv aes 256 {secret}")
        + _s("nxos", "snmp-server user admin network-admin auth md5 {secret} priv aes-128 {secret} localizedkey",
             source=_FX.format("admin", "nxos_9_3_12/show-running-config__baseline.txt"))
        + _s("eos", "snmp-server user netops-ro NETOPS-RO v3 localized 8000000903000000000001 auth sha {secret} "
                    "priv aes {secret}")
        + _s("exos", 'configure snmpv3 add user "netops-ro" authentication sha "{secret}" privacy aes 128 "{secret}"',
             'configure snmpv3 add user "netops-ro" authentication encrypted sha "{secret}"')
        + _s("junos", "set snmp v3 usm local-engine user netops-ro authentication-sha authentication-key {secret}",
             "set snmp v3 usm local-engine user netops-ro privacy-aes128 privacy-password {secret}",
             source=_FX.format("auditor", "juniper-junos-taxonomy"))
        + _s("fabric_engine", "snmp-server user netops-ro sha {secret} aes {secret}")
        + _s("fortios", "set auth-pwd ENC {secret}", "set priv-pwd ENC {secret}")
        + _s("fortiadc", "config system snmp user / edit netops-ro / set auth-pwd ENC {secret}",
             source=_FX.format("admin", "fortiadc_snmp/scoped.out"))
        + _s("fortiadc", "config system snmp user / edit netops-ro / set priv-pwd ENC {secret}")
        + _s("ruckus", "  Authentication Pass Phrase= {secret}", "  Privacy Phrase= {secret}")
        + _s("linux", "createUser netops-ro SHA {secret} AES {secret}"),
    ),
    SecretClass(
        "token", "Token, bearer or API key",
        "API keys, access, refresh and session tokens, bearer values, FortiToken seeds and activation codes, "
        "integration keys in a JSON request body (routing_key, service_key) and the value of --token/--api-key "
        "options.",
        _s("eos", "management api http-commands / token {secret}")
        + _s("fortios", 'config system api-user / edit "netops" / set api-key ENC {secret}', "access_token={secret}")
        # FortiOS 7.6.8 CLI reference: the FortiToken Mobile activation code provisions the OTP seed; a PagerDuty
        # Events integration key in the JSON body of a webhook.
        + _s("fortios", 'config user fortitoken / edit "FTKMOB1234567890" / set activation-code "{secret}"',
             'config system automation-action / edit "pagerduty" / set http-body '
             '"{\\"routing_key\\": \\"{secret}\\", \\"event_action\\": \\"trigger\\"}"')
        # The same key in a plain JSON request body (a log of the sending service, an API answer).
        + _s("linux", '{"routing_key": "{secret}", "event_action": "trigger"}',
             '{"service_key": "{secret}", "event_type": "trigger"}')
        + _s("fortiadc", "set token ENC {secret}")
        + _s("ruckus", "  Token= {secret}")
        + _s("linux", "api_token={secret}", "--api-key={secret}", '{"token": "{secret}"}'),
    ),
    SecretClass(
        "http-credential", "HTTP credential header",
        "Credentials in Authorization and Proxy-Authorization, including signature and proof parameters. "
        "AWS authorization scope and the signed header list stay visible. Values of Cookie and Set-Cookie, "
        "X-Api-Key and every *-token header, in logs, webhook settings and captured requests.",
        _s("fortios", 'config system automation-action / edit "hook" / set http-headers "Authorization: Basic {secret}"',
           'config system automation-action / edit "hook" / set headers "X-Api-Key: {secret}"')
        + _s("fortiadc", "set header-value \"Cookie: session={secret}\"")
        + _s("linux", "Proxy-Authorization: Basic {secret}", "X-Auth-Token: {secret}")
        + _s("linux", "Authorization: PVEAPIToken=operator@pve!api={secret}",
             "PVEAPIToken=operator@pve!api={secret}",
             "Authorization: AWS4-HMAC-SHA256 Credential=id/date/region/service/aws4_request, "
             "SignedHeaders=host;x-amz-date, Signature={secret}"),
    ),
    SecretClass(
        "url-secret", "Secret inside a URL",
        "The password of URL userinfo (scheme://user:{secret}@host), the query parameters token, apikey, "
        "api_key, access_token, sig, signature and password and the token in the path of a Slack, Discord, "
        "Microsoft Teams or Telegram incoming webhook URL. Host, the rest of the path and other parameters stay "
        "visible.",
        _s("ios", "boot system tftp://backup:{secret}@192.0.2.7/image.bin")
        + _s("fortios", 'config system automation-action / edit "hook" / set uri "https://hooks.example.com/notify?token={secret}"')
        # Incoming webhook URLs with the token in the path (WEBHOOK_PATH_FORMS; FortiOS 7.6.8 CLI reference,
        # automation-action slack-notification, microsoft-teams-notification and webhook with a separate protocol).
        + _s("fortios", 'config system automation-action / edit "slack" / set uri '
                        '"https://hooks.slack.com/services/T0PRB1A2B3C/B0PRB4D5E6F/{secret}"',
             'config system automation-action / edit "discord" / set uri '
             '"discord.com/api/webhooks/1187364520918273645/{secret}"',
             'config system automation-action / edit "teams" / set uri "https://contoso.webhook.office.com/webhookb2/'
             '5f2b1c3d-8a9e-4b7f-9c1d-2e3f4a5b6c7d@0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/IncomingWebhook/{secret}"',
             'config system automation-action / edit "telegram" / set uri "api.telegram.org/bot{secret}/sendMessage"')
        + _s("linux", "Dec 08 10:00:01 host1 alert-relay[812]: POST "
                      "https://discord.com/api/webhooks/1187364520918273645/{secret} status=204")
        + _s("fortiadc", "GET /api/report?access_token={secret}&page=2")
        + _s("linux", "Acquire::http::Proxy \"http://proxy:{secret}@proxy.example.com:3128\";"),
    ),
    SecretClass(
        "psk", "Pre-shared key or passphrase",
        "IKE/IPsec pre-shared keys, Wi-Fi WPA PSK, SAE password, DPSK and multi-PSK values, guest passes and "
        "other passphrases.",
        _s("ios", "crypto isakmp key {secret} address 192.0.2.9", " pre-shared-key local {secret}",
           " wpa-psk ascii 0 {secret}")
        # Catalyst 9800 WLAN: `security wpa akm psk` is a line of its own without a key; the key is set by
        # `security wpa psk set-key ascii|hex 0|8 <key>`. No captured C9800 WLAN configuration is in the repository
        # (the C9800 fixtures hold show output only), so the forms are synthetic.
        + _s("ios", *(f" security wpa psk set-key {encoding} {kind} {{secret}}"
                      for encoding in ("ascii", "hex") for kind in (0, 8)))
        + _s("ios", " authentication remote pre-share key {secret}", " authentication local pre-share key 6 {secret}")
        + _s("junos", 'set security ike policy IKE-POL pre-shared-key ascii-text "{secret}"',
             'set security ike policy IKE-POL pre-shared-key hexadecimal "{secret}"')
        + _s("fortios", "set psksecret ENC {secret}", "set passphrase ENC {secret}", "set sae-password ENC {secret}",
             source=_FX.format("admin", "fortios_7_6_8_secret_readback/phase1.out"))
        + _s("ruckus", "  Passphrase= {secret}", "  SAE-Passphrase= {secret}", "  Guest Friendly Key = {secret}",
             "  Key = {secret}", "  PSK = {secret}")
        # ZoneFlex 7055 (Solo 104.0.0.0.1347) `get encryption <wlan>` of a WPA-PSK and of a WEP WLAN.
        + _s("ruckus", "WPA PassPhrase   : {secret}", '\tKey 1:128-bit HEX   "{secret}"',
             source=_FX.format("helper", "ruckus-zoneflex/security-live.json"))
        + _s("linux", "wpa_passphrase={secret}", "psk={secret}")
        + _s("linux", "PresharedKey = {secret}"),
    ),
    SecretClass(
        "aaa-shared-secret", "RADIUS or TACACS+ shared secret",
        "Shared secrets of RADIUS, TACACS+ and RADIUS CoA clients. Server address, port and timers stay visible.",
        _s("ios", "radius-server key 7 {secret}", " key 7 {secret}", "tacacs-server key {secret}")
        + _s("ios", "radius-server key 6 {secret}", "tacacs-server key 6 {secret}")
        + _s("nxos", "radius-server host 192.0.2.50 key 7 {secret} authentication accounting",
             "tacacs-server key 7 {secret}")
        + _s("nxos", "radius-server key 6 {secret}", "tacacs-server key 6 {secret}")
        + _s("eos", "radius-server host 192.0.2.50 key 7 {secret}")
        + _s("eos", "tacacs-server host 192.0.2.50 key 7 {secret}")
        + _s("exos", 'configure radius primary shared-secret encrypted "{secret}"',
             "Shared secret : {secret}", source=_FX.format("auditor", "secret_canary_exos.conf"))
        + _s("junos", 'set system radius-server 192.0.2.50 secret "{secret}"')
        + _s("junos", 'set system tacplus-server 192.0.2.50 secret "{secret}"')
        + _s("fabric_engine", "radius server host 192.0.2.50 key {secret}")
        + _s("fortios", 'config user radius / edit "radius-1" / set secret ENC {secret}',
             'config user tacacs+ / edit "tacacs-1" / set key ENC {secret}')
        + _s("fortiadc", "config system radius / set secret ENC {secret}")
        + _s("ruckus", "  RADIUS Key = {secret}", "  RADIUS Secret= {secret}", "  Shared Secret= {secret}")
        # ZoneFlex 7055 (Solo 104.0.0.0.1347) `get encryption <wlan>` of a WPA 802.1X WLAN.
        + _s("ruckus", "Auth(P) Secret   : {secret}", "Acct(P) Secret   : {secret}",
             source=_FX.format("helper", "ruckus-zoneflex/security-live.json"))
        + _s("linux", "192.0.2.0/24 {secret}"),
    ),
    SecretClass(
        "ipsec-sa-key", "IKE or IPsec security association key",
        "Negotiated key material of IKE and IPsec SAs (FortiOS SK_*, key=, enc/auth keys; Junos and Cisco SA "
        "keys) and the configured keys of manual SAs (OSPFv3 ipsec spi, crypto map set session-key). SPIs, "
        "algorithms, peers and lifetimes stay visible.",
        _s("ios", "  inbound esp sas: / key: {secret}")
        + _s("ios", " ipv6 ospf authentication ipsec spi 256 md5 {secret}",
             " ipv6 ospf encryption ipsec spi 1001 esp aes-cbc 128 {secret} sha1 {secret}",
             " set session-key inbound esp 256 cipher {secret} authenticator {secret}")
        + _s("junos", "  Encryption key: {secret}")
        + _s("fortios", "  SK_ei: {secret}", "  enc: aes-cbc  {secret}", "  dec:key=16 {secret}",
             source=_FX.format("helper", "real/fortios/fg60f_7.6.8_ipsec_ipsec_status_20261118/05-ike-gateway-up.out"))
        + _s("linux", "enc cbc(aes) 0x{secret}", "auth-trunc hmac(sha256) 0x{secret} 128",
             "aead rfc4106(gcm(aes)) 0x{secret} 128", "auth hmac(sha1) 0x{secret}"),
    ),
    SecretClass(
        "private-key", "Private key",
        "WireGuard private keys, PEM private keys (any algorithm, encrypted or not) and their bodies in configuration attributes; "
        "certificates and public keys are not secrets.",
        _s("ios", "-----BEGIN RSA PRIVATE KEY----- {secret} -----END RSA PRIVATE KEY-----")
        + _s("fortios", 'set private-key "-----BEGIN ENCRYPTED PRIVATE KEY----- {secret} -----END ENCRYPTED PRIVATE KEY-----"')
        + _s("linux", "-----BEGIN OPENSSH PRIVATE KEY----- {secret} -----END OPENSSH PRIVATE KEY-----")
        + _s("linux", "PrivateKey = {secret}"),
    ),
    SecretClass(
        "known-target-secret", "Known secret of the target",
        "Every credential of the target that NetOps knows from the inventory or the vault (login password, "
        "enable secret, SNMP credentials, tokens), masked wherever it appears. From scheme 2 on it is matched "
        "on token boundaries, so a short password does not mask part of a host name or a description; a user "
        "name equal to such a secret is masked.",
        tuple(Syntax(platform, "login: {secret}") for platform in PLATFORMS),
    ),
    # 1.0.19: the value of a `set <attribute> <value>` configuration line whose attribute names a credential by its
    # last word (credential_name) and that no class above knows; the final credential-attribute pass of the response
    # redaction chains (netops_core.credential_attributes, docs/security/secret-classes.md). Only the configuration
    # syntax of FortiOS, FortiSwitch (through FortiOS), FortiADC, Junos display set and Junos hierarchical leaves;
    # JSON keys, NAME=value files, XML, positional CLI, free text and logs are outside it.
    SecretClass(
        "credential-attribute", "Credential named by its configuration attribute",
        "The value of a configuration line `set <attribute> <value>` (FortiOS, FortiSwitch, FortiADC; Junos display "
        "set `set ... <attribute> <value>`) whose attribute ends with a credential word (password, passwd, pwd, pass, "
        "passphrase, secret, psk, token, key, credential; also password-hash, key-string, authentication-text) and "
        "that no other class covers. Settings, algorithms, key ids, references, file names, public material, network "
        "addresses and own placeholders stay; key ids, key chains, public, host and CA keys, hash keys and object "
        "identifiers (mkey) are no credentials.",
        # FortiADC OSPF: config router ospf / config ospf-interface / edit <n> / set authentication-text <v> (the
        # forms name one configuration level).
        _s("fortiadc", "config ospf-interface / edit 1 / set authentication-text {secret}")
        + _s("fortios", 'config system ddns / edit 1 / set ddns-key "{secret}"',
             'config system sdn-connector / edit "aws" / set secret-key "{secret}"')
        + _s("junos", 'set system license keys key "{secret}"'),
    ),
)

CLASS_IDS = tuple(item.id for item in CLASSES)
BY_ID = {item.id: item for item in CLASSES}

# Explicit exceptions: words that look like secret labels but name metadata. Each entry: (id, example, why).
NOT_SECRET = (
    ("key-chain-name", "key chain OSPF-KC / key-chain \"HSRP-KC\" / set auth-keychain OSPF-KC", "a name"),
    ("key-id", "key 1 / ntp authentication-key 1 md5 … / key-id 3 / Key Index= 1", "an identifier"),
    ("keychain", "keychain RIP-KC", "a name"),
    ("public-key", "set public-key … / ssh-public-key1 / hostkey-*", "public material"),
    ("rekey", "set rekey enable / gtk-rekey / ptk-rekey", "a setting"),
    ("crypto-key-generate", "crypto key generate rsa modulus 2048", "a command and a key size"),
    ("auth-algorithm", "authentication md5 / message-digest / hmac sha2-256 / auth sha / priv aes 128",
     "an algorithm or mode"),
    ("encrypted-flag", "encrypted (as a flag) / password 7 (type) / secret 9 (type)", "a type flag"),
    ("bgp-community", "Community: 65000:100 no-export / Extcommunity: RT:2:20 / BGP community entries",
     "BGP communities, route targets and extended communities are routing facts"),
    ("fingerprint", "SHA256:… / fingerprint …", "public key fingerprints"),
    ("key-metadata", "key-type / keylife / keepalive / Key Type= / Encryption Key Type= AES", "metadata"),
    ("password-metadata", "passwd-time / password-expire / password-policy / passphrase lifetime 99999",
     "timers and policy"),
    ("user-name", "Login failed for user netops-op / SNMPv3 user name / security model v3 user",
     "an account name is not a secret unless it equals a known secret"),
    ("subscriber-id", "IMSI / ICCID / MSISDN / IMEI", "subscriber identifiers are returned unchanged"),
    # Class credential-attribute (1.0.19): what the attribute name rule (credential_name) and the value gate
    # (credential_value_exception) leave visible on a `set <attribute> <value>` line.
    ("attribute-state", "set auth-password-required enable / set login-passwd '' / set password-expire 90",
     "a setting, a state or an empty value (not set) is diagnostics, no credential"),
    ("attribute-algorithm", "set secret-hash sha256 … / set auth-key md5 …", "an algorithm or type before the value"),
    ("attribute-key-id", "set key 1 / set ntp-key 3", "a key id (up to 5 digits) after a `key` attribute"),
    ("credential-reference", "set private-key-file \"srv.key\" / set client-key \"/etc/ssl/srv.pem\" / "
     "<vault-secret:NAME> / set password-ref …", "a file name, a path or a vault reference, not the value"),
    ("public-material", "set public-key \"ssh-rsa AAAA…\" / -----BEGIN CERTIFICATE-----", "public material"),
    ("access-key-id", "set access-key \"AKIA…\"", "the access key id names an account; the secret key is masked"),
    ("http-header-name", "config http-headers / set key \"Authorization\" / set value … / FortiADC mysql-sharding "
     "set key account_id", "the name of an HTTP header or a column (the bare Fortinet `key`); a header value is masked "
     "by http-credential, a secret `key` field is ENC"),
    ("object-identifier", "mkey (FortiADC) / set hash-key … / set enhanced-hash-key … (Junos)",
     "an object identifier or a load-balancing hash statement"),
    ("attribute-network-fact", "set prefix-list vpn-key 192.0.2.0/24", "an address or prefix is a network fact"),
    ("own-mark", "<REDACTED> / <REDACTED:credential#3> / ENC <redacted-secret> / ********",
     "a placeholder of a redaction (idempotence)"),
)

# ----------------------------------------------------------------------------------------------------------
# Class credential-attribute (1.0.19). credential_name(name) decides from the attribute name alone; the value gate
# credential_value_exception(name, value, following) lets obvious non-values through. Used by
# netops_core.credential_attributes (the masking step) and by classify (the analysis).
# ----------------------------------------------------------------------------------------------------------

CREDENTIAL_HEADS = frozenset((
    "password", "passwords", "passwd", "pwd", "pass", "passphrase", "secret", "secrets", "psk", "psksecret", "token",
    "tokens", "apikey", "authkey", "enckey", "privkey", "key", "credential", "credentials"))
CREDENTIAL_MODIFIERS = frozenset(("hash", "string", "text", "value", "data", "enc", "encrypted", "b64", "base64",
                                  "hex"))
# A `key` after one of these words is public material, a host or CA key or a load-balancing hash statement (Junos
# hash-key and enhanced-hash-key).
KEY_NOT_SECRET_PREFIX = frozenset(("public", "pub", "host", "ca", "trusted", "verify", "hash"))
# Attribute names that are never credentials whatever the rule says: object identifiers and statements (FortiADC mkey,
# Junos hash-key and enhanced-hash-key) and public fields of the FortiOS 7.6.8/8.0.2 field policy whose value is a
# name or a reference (config-fortios-*.json: user radius sso-attribute-key, casb search-key, switch-controller
# parent-key, certificate hsm-local gch-cryptokey, the certificate object of system interface wifi-networks
# wifi-private-key and of wireless-controller wtp-profile radio-N sam-private-key; tests/v1 test_config_full_fortios).
CREDENTIAL_NAME_EXCEPTIONS = frozenset(("mkey", "hash-key", "enhanced-hash-key", "sso-attribute-key", "search-key",
                                        "parent-key", "gch-cryptokey", "wifi-private-key", "sam-private-key"))
# The bare attribute `key` of the Fortinet `set` syntax names a header (automation-action http-headers, FortiADC header
# tables) or a column (FortiADC load-balance profile mysql-sharding); a secret `key` field (TACACS+, NTP, HA) is printed
# ENC and listed by the field policy (netops_core.credential_attributes).
FORTINET_NAME_EXCEPTIONS = frozenset(("key",))
_NAME_SEPARATOR = re.compile(r"[-_.\s]+")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def credential_words(name: str) -> tuple:
    """The words of an attribute name: lower case, split at - _ . blanks and camelCase, trailing digits removed."""
    words = []
    for part in _NAME_SEPARATOR.split(_CAMEL_BOUNDARY.sub(" ", name.strip("\"'"))):
        word = part.lower().rstrip("0123456789")
        if word:
            words.append(word)
    return tuple(words)


def credential_name(name) -> bool:
    """Whether an attribute name carries a credential: its last word (the head of the compound) is a credential word
    (``auth-type`` ends with *type*, ``key-id`` with *id*), or a modifier after a credential word
    (``password-hash``, ``key-string``, ``authentication-text``). ``auth`` alone and ``community``/``cookie`` are no
    heads (an enumeration, the SNMP class, a cookie name)."""
    if type(name) is not str or name.lower() in CREDENTIAL_NAME_EXCEPTIONS:
        return False
    words = credential_words(name)
    if not words:
        return False
    if words[-1] in CREDENTIAL_HEADS:
        return not (words[-1] == "key" and len(words) > 1 and words[-2] in KEY_NOT_SECRET_PREFIX)
    return (words[-1] in CREDENTIAL_MODIFIERS and len(words) > 1 and
            (words[-2] in CREDENTIAL_HEADS or (words[-2] in ("auth", "authentication") and
                                               words[-1] in ("string", "text"))))


# Also the options of FortiOS `config user group` `set password auto-generate|specify|disable` (a public field).
_CREDENTIAL_STATE_EXTRA = frozenset(("valid", "active", "inactive", "present", "absent", "not-set", "auto-generate",
                                     "specify"))
_OWN_MARK = re.compile(r"(?i)^(?:<[^<>\r\n]{1,60}>|\[REDACTED\]|\*+|(?:user|imsi|iccid|msisdn|imei)#[0-9a-f]{6,8}"
                       r"(?:-[0-9]{4})?|SECRET-DATA|NETOPS_REDACTED)$")
# A file name with a key/certificate suffix or a path: absolute, ./ or ~/, with a further segment or a suffix and only
# file-name characters (no base64 `+` or `=`). A base64 value that merely starts with / is masked.
_FILE_REFERENCE = re.compile(r"(?i)\.(?:pem|key|crt|cer|p12|pfx|jks)$|"
                             r"^(?:/|\./|~/)[\w.@-]+(?:/[\w.@-]+)+/?$|^(?:/|\./|~/)[\w@-][\w.@-]*\.[a-z0-9]{1,5}$")
_PUBLIC_MATERIAL = re.compile(r"^(?:ssh-rsa |ssh-ed25519 |ssh-dss |ecdsa-sha2-|sk-ssh-ed25519@|sk-ecdsa-sha2-|"
                              r"-----BEGIN CERTIFICATE|-----BEGIN PUBLIC KEY|-----BEGIN RSA PUBLIC KEY)")
_AWS_ACCESS_KEY_ID = re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")
_HTTP_HEADER_NAMES = frozenset((
    "authorization", "proxy-authorization", "cookie", "set-cookie", "host", "user-agent", "accept", "accept-encoding",
    "accept-language", "content-type", "content-length", "referer", "origin", "via", "forwarded", "connection",
    "cache-control", "pragma", "location", "server", "upgrade", "etag", "if-none-match", "if-match", "range",
    "www-authenticate", "proxy-authenticate", "strict-transport-security", "content-security-policy"))
_HTTP_HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*")


def credential_value_exception(name: str, value: str, following=()) -> str:
    """The NOT_SECRET id that lets ``value`` of the credential attribute ``name`` stay visible, or '' when the value
    is masked. ``value`` is one word without its quotes; ``following`` the words after it on the line. No entropy and
    no length: a human password has a low entropy, a serial number a high one; only obvious non-values pass."""
    words = credential_words(name)
    head = words[-1] if words else ""
    text = value.strip()
    lowered = text.lower()
    if not text:
        return "attribute-state"
    if _OWN_MARK.match(text):
        return "own-mark"
    if lowered in _STATE_WORDS or lowered in _CREDENTIAL_STATE_EXTRA or (
            lowered.rstrip(".,;") in _DIAGNOSTIC_WORDS and not following):
        return "attribute-state"
    if following and (_ALGORITHM_VALUE.fullmatch(text) or _TYPE_TOKEN.fullmatch(text)):
        return "attribute-algorithm"
    if head == "key" and re.fullmatch(r"[0-9]{1,5}", text):
        return "attribute-key-id"
    if _FILE_REFERENCE.search(text) and " " not in text:
        return "credential-reference"
    if _PUBLIC_MATERIAL.match(text):
        return "public-material"
    if head == "key" and _AWS_ACCESS_KEY_ID.match(text):
        return "access-key-id"
    if name.lower() in ("key", "name", "header", "header-name") and _HTTP_HEADER_NAME.fullmatch(text) and (
            lowered in _HTTP_HEADER_NAMES or lowered.startswith("x-")):
        return "http-header-name"
    if _fact_kind(text) in ("ipv4", "ipv6", "mac"):
        return "attribute-network-fact"
    return ""

# ----------------------------------------------------------------------------------------------------------
# Context classifier. ``classify(prefix, value, line=…, section=…)`` names the class of a hidden value from the
# text before it on its line (``prefix``), the hidden text (``value``), the whole line and the enclosing
# configuration section. It never sees more than one line of context and is used for analysis and tests.
# ----------------------------------------------------------------------------------------------------------

_LABEL_IN_VALUE = re.compile(
    r"(?i)^\s*(?:\"?(?:ext)?community|password|passwd|secret|token|api[_ -]?key|(?:access|api)[_ -]?token)\"?"
    r"\s*[:=]\s*")
_PLACEHOLDER = re.compile(r"^(?:<[^<>\r\n]{1,40}>|\[[^\[\]\r\n]{1,40}\]|\*{3,}|SECRET-DATA|NETOPS_REDACTED)$")
_HASH_VALUE = re.compile(r"^[\"']?\$(?:1|2[aby]?|5|6|7|8|9|apr1|y|sha1|pbkdf2[-\w]*)\$")
# Storage types before a value: 0 clear, 5/8/9 hashes, 6/7 Cisco encrypted and 3 the 3DES-encrypted type of NX-OS
# (`key-string 3 <v>`, `ip ospf authentication-key 3 <v>`, `password 3 <v>`, test_secret_classes).
_TYPE_TOKEN = re.compile(r"(?i)^(?:[0356789]|sha512|sha256|sha1|md5|scrypt|pbkdf2|level|algorithm-type)$")
_ALGORITHM = (r"(?:md5|sha|sha-?1|sha-?2?(?:-?224|-?256|-?384|-?512)|hmac-?\S*|aes\S*|des|3des|des56|cbc-des|"
              r"text|simple|null|none|cleartext|message-digest|keyed-md5|keyed-sha1|authentication-\S+|"
              r"privacy-\S+|encrypted|hexadecimal|ascii|ascii-text|plain|plain-text)")
_ALGORITHM_VALUE = re.compile(r"(?i)^" + _ALGORITHM + r"$")
_BGP_COMMUNITY_VALUE = re.compile(
    r"(?i)^(?:(?:RT|SoO|rt|soo|target|origin)[:=]\S*|\d{1,10}:\d{1,10}(?::\d{1,10})?(?:[ ,]\S+)*|"
    r"no-export(?:-subconfed)?|no-advertise|no-peer|local-as|internet|gshut|graceful-shutdown|blackhole|"
    r"accept-own\S*|llgr-stale|no-llgr|none|entries|list|lists|attribute|attributes|\d+/\d+|"
    r"(?:\d+:\d+[ ,]*)+.*)$")
_BGP_CONTEXT = re.compile(r"(?i)(?:bgp|route-map|community-list|extcommunity|large-community|\bRT:|route-target|"
                          r"\bevpn\b|\bvpnv[46]\b|as-path|\bnlri\b|Community:|Extended Community|Large Community)")
_SNMP_CONTEXT = re.compile(r"(?i)(?:snmp|\btrap|rocommunity|rwcommunity|com2sec|community name|"
                           r"security model|secname|Community (?:Index|SecurityName))")
# `password hash sha2`, `password complexity`, `secret level` …: a setting after a password label, not a value.
_PASSWORD_SETTING = re.compile(r"(?i)^(?:hash|complexity|aging(?:-time)?|lockout|history|min-?length|max-?length|"
                               r"policy|expire\S*|strength|encryption|security|prompt|recovery|max-?retr\S*|retry|"
                               r"change|reuse|rules?|options?|required|default-?\S*)(?:\s+[A-Za-z0-9-]{1,16})?$")
_SECRET_WORD = re.compile(r"(?i)(?:pass|secret|\bkey\b|key-string|-key\b|token|communit|psk|credential|\bauth\b|"
                          r"\bpriv\b|cookie|\bcak\b|authorization|signature|\bsig\b|enc\b)")


# A token in the path of an incoming webhook URL (class url-secret): whoever knows it posts to
# the channel, so it is a credential like a token query parameter. Only the services whose URL carries the token at a
# fixed place of the path are recognized, with or without a scheme (a FortiOS webhook names the protocol apart):
# Slack (/services/T…/B…/<token>, /workflows/T…/A…/<id>/<token>, /triggers/T…/<id>/<token>), Discord
# (/api[/vN]/webhooks/<id>/<token>), Microsoft Teams Office 365 connectors (…/IncomingWebhook/<id>/<creator>[/V2<signature>]: the rest of the path) and
# Telegram (/bot<token>/<method>). The host, the IDs before the token and the path after it stay. Power Automate
# and Logic Apps carry their signature in the query parameter `sig` (URL query rule). A path of another service is not
# classified: a word of a path is no credential by itself. Each form has a fixed number of ID segments, so a second
# pass over a masked URL finds no token and never takes an ID for one (idempotence; the response chain applies the
# forms again to the Helper's own output). (path before the token, token)
WEBHOOK_PATH_FORMS = (
    (r"hooks\.slack\.com/(?:services/(?:[A-Za-z0-9]+/){2}|workflows/(?:[A-Za-z0-9]+/){3}|"
     r"triggers/(?:[A-Za-z0-9]+/){2})", r"[A-Za-z0-9_-]+"),
    (r"(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api(?:/v[0-9]{1,2})?/webhooks/[0-9]+/", r"[A-Za-z0-9_-]+"),
    (r"(?:[a-z0-9-]+\.webhook\.office\.com/webhookb2|outlook\.office(?:365)?\.com/webhook)/[^/\s\"'<>]+/"
     r"IncomingWebhook/", r"[A-Za-z0-9_@:=-]+(?:/[A-Za-z0-9_@:=-]+)*"),
    (r"api\.telegram\.org/(?:file/)?bot", r"[A-Za-z0-9:_-]+"),
)
_WEBHOOK_PATH = r"(?<![A-Za-z0-9.-])(?:" + "|".join(prefix for prefix, _ in WEBHOOK_PATH_FORMS) + ")"


def _rule(pattern):
    return re.compile(pattern + r"\s*$", re.I)


AUTHORIZATION_SECRET_PARAMETER = (r"(?:signature|sig|response|proof|mac|(?:oauth[-_])?(?:token|signature)|"
                                  r"(?:access|refresh)[-_]token|client[-_]secret|password)")


# (class, rule name, compiled pattern over the prefix tail). Specific labels precede generic fallbacks.
_CLASS_RULES = (
    ("private-key", "wireguard-private-key", _rule(r"^\s*PrivateKey\s*=")),
    ("private-key", "pem", _rule(r"(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:(?!-----END).)*|"
                                 r"private-key\s+\"?)")),
    ("ipsec-sa-key", "fortios-sk", _rule(r"^\s*SK_[A-Za-z]{1,4}\s*:")),
    ("ipsec-sa-key", "fortios-key=", _rule(r"(?<![\w-])key=\d*")),
    ("ipsec-sa-key", "sa-enc-auth", _rule(r"^\s*(?:enc|dec|auth|ah|esp)\s*:\s*[A-Za-z0-9_-]+")),
    ("ipsec-sa-key", "linux-xfrm", _rule(r"^\s*(?:enc|auth|auth-trunc|aead)\s+\S+\(\S+\)\s+(?:0x)?")),
    ("ipsec-sa-key", "sa-key-label", _rule(r"(?:encryption|authentication|cipher|integrity)\s+key\s*:")),
    # Manual SA keys (OSPFv3 `… ipsec spi N …`, crypto map `set session-key …`): only the key positions, after md5|sha1,
    # after the cipher of esp (3des, des, aes-cbc 128|192|256: IOS requires the key size of aes-cbc), after
    # cipher|authenticator and after `ah SPI`, each with an optional type 0|7. The SPI, the algorithms, the key sizes
    # and the types stay.
    ("ipsec-sa-key", "manual-sa-key",
     _rule(r"(?:\bipsec\s+spi\s+\S+\s+(?:\S+\s+)*?(?:md5|sha1|(?:esp\s+(?:\S+\s+)*?)?(?:3des|des|aes-cbc"
           r"\s+(?:128|192|256)))|\bsession-key\s+(?:inbound|outbound)\s+(?:esp\s+\S+\s+(?:\S+\s+)*?"
           r"(?:cipher|authenticator)|ah\s+\d+))(?:\s+[07])?\s+")),
    ("http-credential", "authorization",
     _rule(r"(?:proxy-)?authorization\s*:\s*(?:[A-Za-z][\w.+-]*\s+|PVEAPIToken=[^=\s]+=)?")),
    ("http-credential", "proxmox-api-token", _rule(r"(?<![\w-])PVEAPIToken=[^=\s]+=")),
    ("http-credential", "authorization-parameter",
     _rule(r"(?<![\w-])(?:proxy-)?authorization\s*:\s*[\w.+-]+\s+"
           rf"(?:.*?[,;]\s*)?{AUTHORIZATION_SECRET_PARAMETER}\s*=\s*[\"']?")),
    ("http-credential", "cookie", _rule(r"(?:set-)?cookie\s*:\s*(?:[^=;\s]+=)?")),
    ("http-credential", "token-header", _rule(r"(?:x-api-key|x-[\w-]*-token|[\w-]+-token)\s*:\s*")),
    ("url-secret", "userinfo", _rule(r"[a-z][a-z0-9+.-]*://[^/\s:@\"']*:")),
    ("url-secret", "query", _rule(r"[?&;](?:token|apikey|api_key|access_token|sig|signature|password|passwd|key)=")),
    ("url-secret", "webhook-path", _rule(_WEBHOOK_PATH)),
    ("snmp-v3-key", "localized", _rule(r"localized(?:v2)?key\s+(?:\S+\s+)?")),
    ("snmp-v3-key", "auth-priv-pwd", _rule(r"(?:set\s+)?(?:auth|priv)-pwd\s+(?:ENC\s+)?")),
    ("snmp-v3-key", "junos-usm", _rule(r"(?:authentication|privacy)-(?:key|password)\s+\"?")),
    ("snmp-v3-key", "snmp-user-auth-priv",
     _rule(r"(?:snmp-server\s+user|snmpv3\s+add\s+user|createuser|snmp\s+user)\b.*\b(?:auth|priv|authentication|"
           r"privacy|md5|sha\S*|aes\S*|des\S*|3des)(?:\s+(?:encrypted|" + _ALGORITHM + r"|\d{2,3}|0x))*\s+\"?")),
    ("snmp-v3-key", "ruckus-phrase", _rule(r"(?:authentication\s+pass\s+phrase|privacy\s+phrase)\s*=\s*")),
    ("snmp-community", "snmp-server-community", _rule(r"snmp-server\s+community\s+\"?")),
    ("snmp-community", "snmp-host-positional",
     _rule(r"snmp-server\s+host\s+\S+(?:\s+(?:traps|informs|vrf\s+\S+|use-vrf\s+\S+|version\s+(?:1|2c)|v1|v2c))*")),
    ("snmp-community", "snmp-table-label",
     _rule(r"(?:snmp\s+)?community\s+(?:name|index|securityname|string(?:\s+(?:configured|is))?)\s*[:=(]?\s*\(?")),
    ("snmp-community", "bad-community-name", _rule(r"bad\s+community\s+(?:name\s*)?\(?")),
    ("snmp-community", "net-snmp", _rule(r"(?:(?:ro|rw)community6?\s+|com2sec6?\s+\S+\s+\S+\s+)")),
    ("snmp-community", "exos-snmpv3-community",
     _rule(r"snmpv3\s+(?:add|delete)\s+community\s+(?:\"[^\"]*\"\s+|\S+\s+)?(?:encrypted\s+)?(?:name\s+)?\"?")),
    ("snmp-community", "exos-snmp-community",
     _rule(r"snmp\s+(?:add|delete)\s+community\s+(?:readonly|readwrite)\s+(?:encrypted\s+)?\"?")),
    ("snmp-community", "junos-community", _rule(r"(?:set\s+snmp\s+)?(?:community|trap-group)\s+\"?")),
    ("snmp-community", "snmp-set-community", _rule(r"set\s+(?:community|name)\s+\"?")),
    ("snmp-community", "ruckus-community", _rule(r"r[ow]\s+community\s*=\s*")),
    ("snmp-community", "snmp-host-user", _rule(r"user\s*:\s*")),
    ("snmp-community", "json-community", _rule(r"\"(?:snmp_)?community\"\s*:\s*\"?")),
    ("aaa-shared-secret", "aaa-key",
     _rule(r"(?:tacacs|tacplus|radius)(?:-server)?\b.*\b(?:key|secret)(?:\s+[067])?\s+\"?")),
    ("aaa-shared-secret", "shared-secret", _rule(r"shared[- ]secret(?:\s+encrypted)?\s*[:=]?\s*\"?")),
    ("aaa-shared-secret", "zoneflex-radius", _rule(r"^\s*(?:auth|acct)\(p\)\s+secret\s*:\s*")),
    ("aaa-shared-secret", "ruckus-radius", _rule(r"(?:radius|accounting|auth(?:entication)?\s+server)\s+"
                                                  r"(?:key|secret)\s*=\s*")),
    ("protocol-key", "macsec-pre-shared-cak", _rule(r"\bpre-shared-key\s+cak\s+\"?")),
    # EOS `mac security` / `key <ckn> 0|7|8a <cak>`: the types the EOS dialect masks (secret_syntax_cisco.py).
    ("protocol-key", "macsec-key", _rule(r"^\s*key\s+[0-9a-f]+\s+(?:[0-9]|8a)\s+")),
    ("protocol-key", "macsec-key-octet-string", _rule(r"^\s*key-octet-string(?:\s+[067])?\s+")),
    ("psk", "wireguard-preshared-key", _rule(r"^\s*PresharedKey\s*=")),
    ("psk", "wpa-psk-set-key", _rule(r"\bsecurity\s+wpa\s+psk\s+set-key\s+(?:ascii|hex)\s+[08]\s+")),
    ("psk", "preshared",
     _rule(r"(?:pre-shared-key(?:\s+(?:ascii-text|hexadecimal|local|remote|address\s+\S+\s+key|"
           r"(?:ckn\s+\S+\s+)?cak))?|psksecret|"
           r"pre-share\s+key(?:\s+[06])?|"
           r"\bpsk|wpa-psk\s+(?:ascii|hex)(?:\s+[067])?|wpa-passphrase|wpa_passphrase|isakmp\s+key|"
           r"sae-password|sae-passphrase|dpsk|mpsk\S*|guest\s*pass|bind-password)\s*[:=]?\s*(?:ENC\s+)?\"?")),
    ("psk", "passphrase", _rule(r"passphrase\s*[:=]?\s*(?:ENC\s+)?\"?")),
    ("psk", "zoneflex-wep-key", _rule(r'^\s*key\s*[1-4]\s*:\s*(?:64|128)-bit\s+(?:hex|ascii)\s+"')),
    ("psk", "ruckus-key", _rule(r"^\s*(?:WEP\s+)?(?:Key|PSK|Dynamic\s+PSK|Guest\s+Friendly\s+Key)\s*=\s*")),
    ("protocol-key", "key-string", _rule(r"key-string(?:\s+[0367])?\s+(?:ENC\s+)?\"?")),
    ("protocol-key", "isis-hello-auth", _rule(r"hello-auth\b.*\bkey\s+")),
    ("protocol-key", "isis-authentication-key",
     _rule(r"(?:^|\s)(?:isis\s+)?authentication\s+(?:key-id\s+\d+\s+algorithm\s+\S+\s+(?:rfc-5310\s+)?)?key"
           r"(?:\s+(?:[0-9]|8a))?\s+")),
    ("protocol-key", "ntp-key-file", _rule(r"^\s*\d+\s+(?:M|MD5|SHA(?:3-\d+|\d*)|AES\S*|RMD160)\s+(?:HEX:|ASCII:)?")),
    ("protocol-key", "authentication-key",
     _rule(r"(?:authentication-key|message-digest-key\s+\d+\s+md5|md5-key|ospf-md5-key|auth-key|"
           r"area-password|domain-password|simple-password|hello-password)(?:\s+\d+)?(?:\s+(?:md5|sha\S*|"
           r"hmac\S*|value|[067]|3))*\s+(?:ENC\s+)?\"?")),
    ("protocol-key", "fhrp-text", _rule(r"(?:standby|vrrp|glbp)\b.*\bauthentication\s+(?:text|md5\s+key-string)"
                                         r"(?:\s+[067])?\s+")),
    ("protocol-key", "ntp-key", _rule(r"ntp\s+(?:key|authentication-key)\s+\d+\s+(?:md5|sha\S*)?(?:\s+[067])?\s*\"?")),
    ("protocol-key", "neighbor-password", _rule(r"neighbor\s+\S+\s+password(?:\s+(?:[067]|encrypted))?\s+\"?")),
    ("protocol-key", "macsec-cak", _rule(r"\bcak\s+(?:\S+\s+)?")),
    ("protocol-key", "ospf-md5", _rule(r"authentication\s+(?:encrypted\s+)?md5\s+\d+\s+(?:key\s+)?\"?")),
    ("token", "token-label",
     _rule(r"(?<!\w)(?:api[_ -]?key|api[_ -]?token|access[_ -]?token|refresh[_ -]?token|session[_ -]?token|token|bearer|"
           r"fortitoken\S*|activation-code)\s*[:=]?\s*(?:ENC\s+)?\"?")),
    # PagerDuty Events integration keys in a JSON request body (a FortiOS webhook `http-body`).
    # The plain JSON member ({"routing_key": "…"}) reaches the rules as `routing_key: ` (_JSON_KEY); the escaped one of a
    # FortiOS http-body ({\\"routing_key\\": \\"…) keeps its quotes.
    ("token", "json-integration-key",
     _rule(r'(?:\\?"(?:routing_key|service_key)\\?"|(?<![\w-])(?:routing_key|service_key))\s*:\s*\\?"?')),
    ("token", "cli-option", _rule(r"--(?:token|api-key|api-token|access-token)(?:=|\s+)")),
    ("password-hash", "enc", _rule(r"\bENC\s+")),
    ("password-hash", "cisco-typed", _rule(r"(?:password|key|key-string|md5)\s+[67]\s+")),
    ("password-hash", "password-label",
     _rule(r"(?<!\w)(?:enable\s+(?:algorithm-type\s+\S+\s+)?)?(?:password|passwd|secret|encrypted-password|"
           r"root-authentication\s+\S+|pass)(?:\s+(?:level\s+\d+|[0-9]|sha512|sha256|sha1|md5|scrypt|pbkdf2))*"
           r"\s*[:=]?\s*(?:ENC\s+)?\"?")),
    ("password-hash", "exos-account", _rule(r"account\s+(?:(?:admin|user)\s+)?\S+\s+encrypted\s+\"?")),
    # EXOS `configure account <name> {encrypted} {<password>}`, `create account <type> <name> <password>` and the
    # Admin rotation `configure account <name> password <old> <new>`: a password typed right after the name.
    ("password-hash", "exos-account-clear",
     _rule(r"(?:^|\s)(?:configure\s+account\s+(?!all\s)|create\s+account\s+(?:admin|user|lawful-intercept)\s+)"
           r"[^\s\"]+\s+(?:password\s+(?:\S+\s+)?)?\"?")),
    ("password-hash", "shadow", _rule(r"^[ \t]*[^:\s]+:")),
    ("password-hash", "account-hash", _rule(r"^[ \t]*[^:\s]+:\$[^:\s]*")),
    ("password-hash", "cli-option", _rule(r"--(?:password|passwd|secret)(?:=|\s+)")),
)

# These rules can match a prefix through a type or algorithm immediately before the value.
_POSITIONAL_TYPE_RULE_NAMES = frozenset((
    "authentication-key", "aaa-key", "key-string", "neighbor-password", "ntp-key", "fhrp-text", "cisco-typed",
    "macsec-key-octet-string", "wpa-psk-set-key", "manual-sa-key"))
_POSITIONAL_TYPE_RULES = tuple(pattern for _, rule, pattern in _CLASS_RULES if rule in _POSITIONAL_TYPE_RULE_NAMES)
if _POSITIONAL_TYPE_RULE_NAMES - {rule for _, rule, _ in _CLASS_RULES}:  # a renamed rule must not drop out silently
    raise RuntimeError("unknown positional type rule: %s" % sorted(
        _POSITIONAL_TYPE_RULE_NAMES - {rule for _, rule, _ in _CLASS_RULES}))

# A word that no rule takes as a keyword: a rule that also accepts it in place of a token names any value there.
_PROBE = "Qz9-probe-value"
_PEM_ARMOR = re.compile(r"^[\"']?-----(?:BEGIN|END)\b")


def _grammar_word(prefix: str, head: str, following: list[str]) -> bool:
    """``head`` is a keyword, type or algorithm of a class rule and not its value: on an aligned line a rule that
    matches the prefix through ``head`` and up to two more tokens, with a token still after them, and that does not
    accept an arbitrary word in place of ``head`` (``authentication md5 1 key "v"``, ``pre-shared-key ckn C cak v``,
    ``snmp-server host A traps version 2c c``, ``set password ENC v``, ``priv aes 256 v``, ``md5 0 v``)."""
    for count in range(1, min(3, len(following) - 1) + 1):
        rest = " ".join(following[1:count]) + " " if count > 1 else ""
        through, probe = prefix + head + " " + rest, prefix + _PROBE + " " + rest
        if any(pattern.search(through) and not pattern.search(probe) for _, _, pattern in _CLASS_RULES):
            return True
    return False

_EXCEPTIONS = (
    ("key-chain-name", _rule(r"(?:key[- ]chain|keychain|auth-keychain|key-chain\s+name)\s*[:=]?\s*\"?")),
    ("public-key", _rule(r"(?:public-key\S*|ssh-public-key\d*|hostkey\S*|host-key\S*)\s*[:=]?\s*\"?")),
    ("rekey", _rule(r"\S*rekey\S*\s*[:=]?")),
    ("key-metadata", _rule(r"(?:key[ -]?(?:index|type|id|lifetime|life\S*|size|length|usage|name)|keepalive|"
                           r"encryption\s+key\s+type|keylife\S*|key-type)\s*[:=]?\s*")),
    ("password-metadata", _rule(r"(?:passwd-time|password-expire\S*|password-policy|password\s+(?:lifetime|"
                                r"warntime|gracetime|policy|strength|history)|passphrase\s+(?:lifetime|warntime|"
                                r"gracetime)(?:\s+\d+)*)\s*[:=]?\s*")),
    ("crypto-key-generate", _rule(r"crypto\s+key(?:\s+\S+)*")),
)

# URL userinfo (class url-secret), one rule for Helper, Admin and Auditor collection errors. RFC 3986: the
# authority ends at the first "/", "?" or "#", so an "@" in a query or fragment keeps the host, port and query visible
# (https://host:8443?to=ops@example.org stays whole). A raw "?" or "#" in a password crosses that end only when the
# text before it holds ":" and a value that cannot be a port (user:pa?ss#1@host). Group 1 is the scheme with "://",
# group 2 the userinfo without its "@"; the match ends with that "@".
URL_MISTYPED_USERINFO = r"""[^/?#@\[\]\s"':]*:(?=[^/?#@\s"']*[^0-9/?#@\s"'])[^/?#@\s"']*[?#][^/\s"']*"""
URL_USERINFO = re.compile(r"""(?i)(\b[a-z][a-z0-9+.-]*://)([^/?#\s"']+|""" + URL_MISTYPED_USERINFO + ")@")


def mask_url_userinfo(text, mask, keep=None):
    """``text`` with the whole userinfo of every URL (URL_USERINFO) replaced by ``mask()``; the scheme, the "@", the
    host, the port, the path and the query stay. One behaviour for Helper, Admin and Auditor: the user is masked
    with the password, because a token often stands in the place of the user (``https://KEY:@host``, ``curl -u KEY:``,
    ``https://ghp_TOKEN:x-oauth-basic@github.com``). ``keep(userinfo)`` true leaves a userinfo that is already a
    placeholder of a redaction (no second masking of a published text)."""
    def replace(match):
        if keep is not None and keep(match[2]):
            return match[0]
        return match[1] + mask() + "@"

    return URL_USERINFO.sub(replace, text)


# The rule of WEBHOOK_PATH_FORMS for the redactors: group 1 is everything up to the token, group 2 the token.
WEBHOOK_PATH_SECRETS = tuple(re.compile(r"(?i)(?<![A-Za-z0-9.-])(" + prefix + r")(" + token + ")")
                             for prefix, token in WEBHOOK_PATH_FORMS)


def mask_webhook_path_secrets(text, mask):
    """``text`` with the token of every recognized webhook URL path (WEBHOOK_PATH_SECRETS) replaced by ``mask()``."""
    for pattern in WEBHOOK_PATH_SECRETS:
        text = pattern.sub(lambda match: match[1] + mask(), text)
    return text

# Authentication schemes of `Authorization:`/`Proxy-Authorization:` (IANA registry and common vendor schemes),
# compared case-insensitively. Only these words before the credential are not values: a PVE
# token `PVEAPIToken=…` or a credential without a scheme is the value even when the line continues after it.
_AUTHORIZATION_SCHEMES = frozenset((
    "basic", "bearer", "digest", "negotiate", "ntlm", "token", "ssws", "aws4-hmac-sha256", "hoba", "mutual",
    "oauth", "dpop", "gnap", "privatetoken", "concealed", "vapid", "scram-sha-1", "scram-sha-256", "kerberos"))
_QUOTED_SNMP_WORD = r"""(?:"(?:[^"\\\r\n]|\\[^\r\n])*"|'[^'\r\n]*')"""
SNMP_HOST_START = r"[ \t]*(?:(?:snmp-server|snmp)[ \t]+host|snmp-agent)[ \t]+"
_SNMP_HOST_PREFIX = SNMP_HOST_START + rf"(?:{_QUOTED_SNMP_WORD}|[^\s\"']+)(?:[ \t]+(?:{_QUOTED_SNMP_WORD}|[^\s\"']+))*?"
SNMP_HOST_COMMUNITY = re.compile(
    rf"(?im)^{_SNMP_HOST_PREFIX}[ \t]+community[ \t]+(?P<value>{_QUOTED_SNMP_WORD}|[^\s\"']+)"
)
SNMP_LABELED_COMMUNITY_PREFIX = (
    r'[ \t]*(?:(?:snmp[ \t]+)?community[ \t]+(?:name|securityname)[ \t]*:[ \t]*'
    r'|/?snmp[ \t]+community[ \t]+add(?:[ \t]+\S+)*?[ \t]+name[ \t]*=[ \t]*'
    r'|config[ \t]+snmp[ \t]+community[ \t]+create[ \t]+'
    r'|snmp-agent[ \t]+community[ \t]+(?:read|write)[ \t]+(?:(?:cipher|simple)[ \t]+)?)'
)
SNMP_LABELED_COMMUNITY = re.compile(
    rf"(?im)^{SNMP_LABELED_COMMUNITY_PREFIX}(?P<value>{_QUOTED_SNMP_WORD}|[^\s\"']+)"
)
_SNMP_BEFORE_COMMUNITY = re.compile(
    rf"(?i)(?:(?<![\w-])(?:snmp(?:-server)?|trap(?:[\s-]+server)?)\s+(?:community|trap-group)"
    rf"|^{_SNMP_HOST_PREFIX}[ \t]+community)\s*[:=]?\s*[\"']?$"
)
JUNOS_SNMP_BLOCK = re.compile(r"(?i)\bsnmp\s*\{")
_JUNOS_TOKEN = re.compile(rf'/\*[\s\S]*?(?:\*/|\Z)|\#[^\r\n]*|{_QUOTED_SNMP_WORD}|[{{}};]|[^\s{{}};"\'#]+')
FORTINET_SNMP_SECTION = re.compile(r"(?i)^(?:system snmp|switch-controller snmp-community|"
                                   r"wireless-controller snmp|snmp-community)(?:\s|$)")


def junos_snmp_communities(text: str):
    """Yield the community name spans from Junos configuration inside an SNMP block."""
    if not JUNOS_SNMP_BLOCK.search(text):
        return
    depth = snmp_depth = 0
    statement = []
    for token in _JUNOS_TOKEN.finditer(text):
        word = token.group()
        if word.startswith(("#", "/*")):
            continue
        if word == "{":
            depth += 1
            if not snmp_depth and len(statement) == 1 and statement[0].group().lower() == "snmp":
                snmp_depth = depth
            elif snmp_depth and len(statement) == 2 and statement[0].group().lower() == "community":
                yield statement[1].span()
        elif word == "}":
            if depth == snmp_depth:
                snmp_depth = 0
            depth = max(0, depth - 1)
        if word in ("{", "}", ";"):
            statement.clear()
        elif word.lower() == "snmp" and not text[text.rfind("\n", 0, token.start()) + 1:token.start()].strip():
            statement[:] = [token]
        elif len(statement) < 3:
            statement.append(token)
_ENC_SHAPE = re.compile(r"[\"']?[A-Za-z0-9+/]{12,}={0,2}[\"']?")
_ENC_FREE_TEXT = re.compile(r"(?i)\b(?:description|descr|comments?|alias|name|label|title|text)\s+[\"']ENC\s+$")
def _enc_continued(line_tail: str, value: str, aligned) -> bool:
    """The line goes on after the token that follows ENC (up to an escaped line break or a quote of raw JSON)."""
    if aligned is None:
        return False
    rest = line_tail[len(value):]
    return bool(re.split(r'\\[nrt]|"', rest, maxsplit=1)[0].strip())


_KEY_ID_LABEL = _rule(r"\b(?:key|key-id|authentication-key|message-digest-key|key\s+index)\s*[:=]?")
_POSITIONAL_KEY_ID = _rule(r"\b(?:ntp\s+(?:key|authentication-key)|message-digest-key)")
_ALGORITHM_LABEL = _rule(r"(?:password|passwd|secret|key|key-string|auth\w*|priv\w*|hmac|md5|encrypted|"
                         r"authentication-key|message-digest)\s+(?:\S+\s+)?")
_SNMP_ALGORITHM_LABEL = _rule(r"\b(?:auth|priv|authentication|privacy)(?:\s+encrypted)?")
_BARE_SECRET_LABEL = _rule(r"\b(?:password|passwd|secret|passphrase|psk)\s+")
_SECRET_ASSIGNMENT = _rule(r"(?:\bset\s+\S+|\busername\b.*\b(?:password|secret)|\benable\s+(?:password|secret))\s+")


@dataclass(frozen=True)
class Verdict:
    verdict: str        # "secret", "not-secret", "suspect" (a secret label without a class rule), "fact"
    name: str           # class id, exception id or fact kind
    rule: str = ""


def _fact_kind(value: str) -> str:
    text = value.strip().strip("\"'")
    if not text:
        return "whitespace"
    if "\n" in text:
        return "multiline"
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?", text):
        return "ipv4"
    if re.fullmatch(r"[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}", text):
        return "mac"
    if ":" in text and re.fullmatch(r"[0-9A-Fa-f:.]{2,45}(?:/\d{1,3})?", text) and text.count(":") >= 2:
        return "ipv6"
    if _BGP_COMMUNITY_VALUE.match(text):
        return "bgp-community"
    if re.fullmatch(r"\d+", text):
        return "number"
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.[A-Za-z]{2,}", text):
        return "hostname"
    if re.fullmatch(r"\S+", text):
        return "word"
    return "text"


_JSON_KEY = re.compile(r'"([A-Za-z_][\w.-]*)"\s*:\s*"?$')
_JSON_ESCAPE = re.compile(r"\\[nrt]")
_MARKER_END = re.compile(r"(?:<REDACTED[^<>]*>|\[REDACTED\]|<[a-z-]*redacted[a-z-]*>|<PRIVATE-KEY-REDACTED>)\W*$", re.I)
_STATE_WORDS = frozenset(("enabled", "disabled", "enable", "disable", "true", "false", "null", "yes", "no", "on",
                          "off", "none", "n/a", "set", "unset", "configured", "not-configured", "up", "down"))
# Words that a community label rule takes from tables, counters and sentences: headings, not values.
_LABEL_WORDS = frozenset(("name", "names", "group", "groupname", "index", "uses", "access", "entries", "list",
                          "attribute", "attributes", "string", "strings", "securityname", "context", "table",
                          "readonly", "readwrite", "ro", "rw", "read-only", "read-write", "type", "status", "view",
                          "level", "mode", "id"))
# Words after a secret label in counters and messages (`PSK mismatch error`, `Password failure`): not values.
_DIAGNOSTIC_WORDS = frozenset(("mismatch", "mismatches", "failure", "failures", "failed", "fail", "error", "errors",
                               "timeout", "timeouts", "invalid", "required", "missing", "expired", "rejected",
                               "retries", "attempts", "changed", "change", "count", "counter", "wrong", "incorrect",
                               "accepted", "ok", "success", "successful", "unknown", "prompt", "length", "too", "mode"))
_SHADOW_LINE = re.compile(r"^[ \t]*[^\s:]+:[^:\s]*:\d*:\d*:\d*:\d*:\d*:\d*:[^:]*$")
_USER_NAME = _rule(r"(?:for\s+user|invalid\s+user|user(?:name)?\s*[=:]|login\s+(?:failed|incorrect)\s+(?:for\s+)?)\s*")
_VAULT_REFERENCE = _rule(r"(?:password|passwd|secret|key|token|credential)[-_]ref\"?\s*[:=]?\s*\"?")


# The prefix of the value of a `set <attribute> [ENC] <value>` line (FortiOS, FortiADC; Junos display set
# `set ... <attribute> <value>`): the attribute is the word right before the value.
_SET_ATTRIBUTE_PREFIX = re.compile(r"""^[ \t]*set[ \t]+(?:(?:"(?:[^"\\]|\\.)*"|[^\s"]+)[ \t]+)*?"""
                                   r"""(?P<name>[A-Za-z][A-Za-z0-9_.+()-]*)[ \t]+(?:ENC[ \t]+)?["']?$""")


def classify(prefix: str, value: str, *, line: str = "", section: str = "") -> Verdict:
    """The class of a hidden ``value`` that follows ``prefix`` on its line (``line`` the whole line,
    ``section`` the enclosing configuration section, both optional)."""
    # Align the prefix with ``line``: a prefix taken from a whole text ends with the start of the line (its last
    # line); a prefix without the indentation of the line is found inside it. Only an aligned position may decide
    # from the token after the value.
    start = prefix.rsplit("\n", 1)[-1]
    if line and line.startswith(start):
        aligned = len(start)
    elif line and start and line.find(start + value) >= 0:
        aligned = line.find(start + value) + len(start)
    else:
        aligned = None
    line_tail = line[aligned:] if aligned is not None else value
    snmp_line = line or start + value
    offset = aligned if aligned is not None else len(start)
    if labeled := SNMP_LABELED_COMMUNITY.match(snmp_line) or SNMP_HOST_COMMUNITY.match(snmp_line):
        low, high = labeled.span("value")
        return (Verdict("secret", "snmp-community", "snmp-labeled-community") if low <= offset < high
                else Verdict("fact", _fact_kind(value)))
    if any(low <= offset < high for low, high in junos_snmp_communities(snmp_line)):
        return Verdict("secret", "snmp-community", "junos-community")
    if "snmp" in section.lower() and re.fullmatch(r"(?i)[ \t]*set[ \t]+community[ \t]+[\"']?", start):
        return Verdict("secret", "snmp-community", "snmp-set-community")
    prefix = _JSON_ESCAPE.sub(" ", prefix[-160:])
    prefix = _JSON_KEY.sub(lambda match: match.group(1) + ": ", prefix)
    label = _LABEL_IN_VALUE.match(value)
    if label:
        prefix, value = prefix + label.group(0), value[label.end():]
        line_tail = line_tail[label.end():]
    prefix = prefix.replace("\r", " ").replace("\n", " ")
    stripped = value.strip()
    context = line or (prefix + value)
    if re.fullmatch(r"(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]*[0-~]|[\x00-\x08\x0b-\x1f\x7f-\x9f]|\s)+", value):
        return Verdict("not-secret", "terminal-control") if stripped else Verdict("fact", "whitespace")
    words = _JSON_ESCAPE.sub(" ", stripped).split()
    head = words[0].strip("\"'") if words else stripped
    if "PRIVATE KEY" in value:
        return Verdict("secret", "private-key", "pem")
    if _PEM_ARMOR.match(stripped):
        return Verdict("not-secret", "label-word")  # the BEGIN or END line of a PEM block, not its body
    if _HASH_VALUE.match(stripped):
        return Verdict("secret", "password-hash", "hash-value")
    if re.match(r"^ENC\s+\S", stripped):
        return Verdict("secret", "password-hash", "enc-value")
    # On an aligned line every token is classified alone (test_secret_classes): the line continues after it.
    following_words = _JSON_ESCAPE.sub(" ", line_tail).split() if aligned is not None else []
    continued = len(stripped.split()) == 1 and len(following_words) >= 2 and following_words[0] == stripped
    if re.search(r"(?i)\bauthorization\s*:\s*aws4-hmac-sha256\s+", context):
        if (re.match(r"(?i)^(?:credential|signedheaders)(?:=|$)", stripped) or
                re.search(r"(?i)\b(?:credential|signedheaders)\s*=\s*$", prefix)):
            return Verdict("fact", _fact_kind(value))
    if continued and stripped == "ENC":
        return Verdict("not-secret", "encrypted-flag")  # FortiOS/FortiADC `set … ENC <value>`
    if stripped.startswith("SHA256:") or re.search(r"(?i)fingerprint\s*[:=]?\s*$", prefix):
        return Verdict("not-secret", "fingerprint")
    if not re.search(r"[A-Za-z0-9]", stripped) and not _PLACEHOLDER.fullmatch(stripped):
        return Verdict("fact", "punctuation")
    if not stripped:
        return Verdict("not-secret", "label-word")
    if re.fullmatch(r"\d+", stripped) and re.search(r"\S\s{3,}:\s*$", prefix):
        return Verdict("fact", "counter")
    if _MARKER_END.search(prefix.rstrip()) and not _PLACEHOLDER.fullmatch(stripped):
        # The secret before it is masked already; this is the text after it.
        return Verdict("fact", _fact_kind(value))
    if re.match(r"(?i)NOPASSWD:", stripped) or (re.search(r"(?i)\bNO$", prefix) and re.match(r"(?i)PASSWD:", stripped)):
        return Verdict("not-secret", "sudoers-tag")
    if _VAULT_REFERENCE.search(prefix):
        return Verdict("not-secret", "vault-reference")
    if re.search(r"(?i)\buser\s*:\s*$", prefix) and re.search(r"(?i)security\s+model\s*:\s*v(?:1|2c)\b", context):
        return Verdict("secret", "snmp-community", "snmp-host-user")
    if re.search(r"(?i)(?:radius|tacacs|ldap)", section) and re.search(r"(?i)set\s+(?:secret|key|password)\s+(?:ENC\s+)?$", prefix):
        return Verdict("secret", "aaa-shared-secret", "section-secret")
    if re.search(r"(?i)ntp|ospf|bgp|rip|vrrp|isis", section) and \
            re.search(r"(?i)set\s+(?:key|md5-key|auth-key|key-string|authentication-key)\s+(?:ENC\s+)?$", prefix):
        return Verdict("secret", "protocol-key", "section-key")
    if _USER_NAME.search(prefix) and len(words) == 1:
        return Verdict("not-secret", "user-name")
    for name, pattern in _EXCEPTIONS:
        if pattern.search(prefix):
            return Verdict("not-secret", name, name)
    state = head.lower() in _STATE_WORDS
    diagnostic = head.lower().rstrip(".,;") in _DIAGNOSTIC_WORDS and len(words) <= 3
    key_id = re.fullmatch(r"\d{1,5}", stripped) and _KEY_ID_LABEL.search(prefix)
    if key_id and _POSITIONAL_KEY_ID.search(prefix):
        return Verdict("not-secret", "key-id")
    algorithm = _ALGORITHM_VALUE.fullmatch(head) is not None
    type_token = algorithm or _TYPE_TOKEN.fullmatch(head)
    algorithm_or_type = type_token and len(words) == 1 and _ALGORITHM_LABEL.search(prefix)
    if type_token and len(words) == 1:
        following = _JSON_ESCAPE.sub(" ", line_tail).split(maxsplit=1)
        if following and following[0] == head:
            through_type = prefix + head + " "
            if any(pattern.search(through_type) for pattern in _POSITIONAL_TYPE_RULES):
                if len(following) == 2:
                    return Verdict("not-secret", "auth-algorithm" if algorithm else "encrypted-flag")
                # An exact terminal token at this position is the value on an explicit configuration line.
                if aligned is not None:
                    algorithm_or_type = False
    bare_label = _BARE_SECRET_LABEL.search(prefix) and not _SECRET_ASSIGNMENT.search(prefix)
    password_setting = bare_label and _PASSWORD_SETTING.match(stripped)
    community = re.search(r"(?i)communit(?:y|ies)\b[^\r\n]*$", prefix) or re.search(r"(?i)^\s*communit", value)
    if community and (head.rstrip(":.,").lower() in _LABEL_WORDS or head.endswith(":")) and len(words) <= 2:
        return Verdict("not-secret", "label-word")
    if head.endswith(":") and len(words) == 1:
        return Verdict("not-secret", "label-word")
    bgp_value = _BGP_COMMUNITY_VALUE.match(stripped) is not None
    snmp = _SNMP_CONTEXT.search(context) is not None or "snmp" in section.lower()
    # A bare `community <value>` is an SNMP community only next to its SNMP syntax: right after `snmp`/`snmp-server`
    # or in an SNMP section; another SNMP word elsewhere on the line is no context (1.0.18).
    snmp_near = "snmp" in section.lower() or _SNMP_BEFORE_COMMUNITY.search(prefix) is not None
    if community and not snmp and (bgp_value or _BGP_CONTEXT.search(context)):
        return Verdict("not-secret", "bgp-community", "bgp-community")
    if community and snmp and bgp_value and _BGP_CONTEXT.search(context):
        return Verdict("not-secret", "bgp-community", "bgp-community")
    if continued and _grammar_word(prefix, head, following_words):
        return Verdict("not-secret", "auth-algorithm" if algorithm else "encrypted-flag" if type_token else
                       "label-word")
    for name, rule, pattern in _CLASS_RULES:
        if not pattern.search(prefix):
            continue
        if rule == "authorization" and continued and head.lower() in _AUTHORIZATION_SCHEMES and \
                re.search(r"(?i)authorization\s*:\s*$", prefix):
            # The scheme of `Authorization: <scheme> <credentials>`; any other word is the credential.
            return Verdict("not-secret", "label-word")
        if rule == "enc" and not _ENC_SHAPE.fullmatch(stripped) and (
                continued or _enc_continued(line_tail, value, aligned)
                or _fact_kind(stripped) in ("ipv4", "ipv6") or _ENC_FREE_TEXT.search(prefix)):
            # ENC is a word of its own outside FortiOS/FortiADC (Junos `set vlans ENC vlan-id 30`, `address ENC
            # 192.0.2.5/32`, a description "ENC uplink"); as the response chain (sanitize.FORTI_ENC), the next token
            # is a value when it ends its line or has the base64 shape of an ENC value.
            continue
        if name == "snmp-community" and rule in ("junos-community", "snmp-set-community", "snmp-host-user") \
                and not snmp and not (rule == "junos-community" and "set snmp" in context):
            continue
        if name == "snmp-community" and rule in ("junos-community", "snmp-set-community") and not snmp_near:
            continue
        if name == "snmp-community" and rule == "snmp-set-community" and "name" in prefix[-12:].lower() and \
                "community" not in section.lower():
            continue
        if name == "password-hash" and rule == "shadow" and not _SHADOW_LINE.match(line or prefix + value):
            continue
        if rule == "exos-account-clear" and head.lower() in ("password-policy", "encrypted", "password"):
            continue  # a setting or a flag after the account name (plugins/xt/disclosure/secret_syntax_exos.py)
        if rule == "junos-usm" and not re.search(r"(?i)snmp|usm", context):
            continue
        if rule == "manual-sa-key" and aligned is None and stripped in ("0", "7"):
            # Without the line a lone 0|7 at a key position is the type: a manual SA key is a hexadecimal string.
            return Verdict("not-secret", "encrypted-flag")
        if rule == "macsec-key" and not re.search(r"(?i)\bmac(?:sec| security)\b", section):
            continue
        if rule == "snmp-user-auth-priv" and algorithm and _SNMP_ALGORITHM_LABEL.search(prefix):
            continue
        if rule in ("password-label", "passphrase", "preshared") and bare_label and (
                state or diagnostic or password_setting or algorithm_or_type):
            continue
        return Verdict("secret", name, rule)
    if key_id:
        return Verdict("not-secret", "key-id")
    if password_setting:
        return Verdict("not-secret", "password-setting", "password-setting")
    if state:
        return Verdict("fact", "state")
    if diagnostic:
        return Verdict("fact", "diagnostic-word")
    if algorithm_or_type:
        return Verdict("not-secret", "auth-algorithm" if algorithm else "encrypted-flag")
    if re.search(r"(?i)communit(?:y|ies)\s*[:=]?\s*\"?$", prefix):
        return Verdict("secret", "snmp-community", "community-label") if snmp_near else \
            Verdict("suspect", "community-without-context")
    attribute = _SET_ATTRIBUTE_PREFIX.match(start)
    if attribute is not None and attribute.group("name").lower() in FORTINET_NAME_EXCEPTIONS and \
            re.match(r"^[ \t]*set[ \t]+" + re.escape(attribute.group("name")) + r"[ \t]", start):
        attribute = None   # the Fortinet form `set key <value>`: a header or column name (credential_attributes)
    if attribute is not None and credential_name(attribute.group("name")) and (
            aligned is None or not line_tail[len(value):].strip().strip("\"'")):
        # The last value of a `set <attribute> <value>` line (class credential-attribute, 1.0.19).
        exception = credential_value_exception(attribute.group("name"), words[0].strip("\"'") if words else "",
                                               words[1:])
        if exception:
            return Verdict("not-secret", exception)
        return Verdict("secret", "credential-attribute", "attribute-name")
    tail = " ".join(word for word in prefix.split()[-2:] if not _PLACEHOLDER.fullmatch(word))
    if _SECRET_WORD.search(tail):
        return Verdict("suspect", "secret-label-without-class")
    if _PLACEHOLDER.fullmatch(stripped):
        return Verdict("fact", "placeholder")
    return Verdict("fact", _fact_kind(value))


# ----------------------------------------------------------------------------------------------------------
# Positions. ``secret_at(text, position)`` classifies the token around one character of a whole text (its line as
# context): the secret-class floor of the redaction tests (a character a released chain hid must stay hidden only
# when it lies in a secret-class value). A token is the run between separators (blanks, quotes, JSON punctuation,
# `=`, `:`, escaped line breaks and terminal controls), as in scripts/redaction_floor_diff.py. Only a "secret"
# verdict counts: the list of classes is closed, a "suspect" (a secret label without a class rule) is not a class.
# ----------------------------------------------------------------------------------------------------------

_TOKEN_CONTROL = r"(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]*[0-~]|[\x00-\x08\x0b-\x1f\x7f-\x9f])+"
_TOKEN_SEPARATOR = re.compile(_TOKEN_CONTROL + r"|[\s\"'=:\[\]{},;()]|\\u001[bB](?:\[[0-?]*[ -/]*[@-~]|[ -/]*[0-~])"
                              r"|\\[nrt\"]|\\\\")


def token_at(text: str, position: int) -> tuple[int, int]:
    """The (start, end) of the token around ``position``; a separator character is a token of its own."""
    start = text.rfind("\n", 0, position) + 1
    end = len(text)
    for match in _TOKEN_SEPARATOR.finditer(text, start):
        if match.end() <= position:
            start = match.end()
        elif match.start() <= position:
            return position, position + 1
        else:
            end = match.start()
            break
    return start, end


def skip_separators(text: str, position: int) -> int:
    """The first position at or after ``position`` that is no separator of token_at on its line (the start of the value
    after a label); a line end stops it. Every step moves forward, so a separator form that could match empty never
    stops the scan."""
    while ((separator := _TOKEN_SEPARATOR.match(text, position)) is not None and separator.end() > position
           and "\n" not in separator[0]):
        position = separator.end()
    return position


# ----------------------------------------------------------------------------------------------------------
# Values after a label in any text (1.0.19, value rules secret-class-values-3): the JSON integration keys routing_key and
# service_key (rule json-integration-key, plain or escaped JSON) and the FortiToken activation code (rule token-label),
# also in free text (a comment, a device message). The redactors that mask them (the Helper value rules, the Admin
# output projection, the gateway) take the labels, the words that select their candidate strings and the spans from
# here, with the webhook path forms (WEBHOOK_PATH_SECRETS).
# ----------------------------------------------------------------------------------------------------------

SECRET_VALUE_LABELS = ("routing_key", "service_key", "activation-code")
_SECRET_VALUE_LABEL = re.compile(r"(?i)(?<![\w-])(?:" + "|".join(map(re.escape, SECRET_VALUE_LABELS)) + r")(?![\w-])")
# Every webhook path form names one of these words; a text without any of them holds no webhook path token.
WEBHOOK_PATH_WORDS = ("webhook", "slack", "telegram")
if not all(any(word in prefix.lower() for word in WEBHOOK_PATH_WORDS) for prefix, _ in WEBHOOK_PATH_FORMS):
    raise RuntimeError("a webhook path form names none of WEBHOOK_PATH_WORDS")
# The start of a value that is already a placeholder of a redaction or a vault reference (idempotence).
PLACEHOLDER_STARTS = ("[REDACTED]", "<REDACTED", "<redacted", "<vault-", "ENC <redacted")


# The CodeQL query py/clear-text-logging-sensitive-data takes the result of a call whose name contains secret for a
# secret, unless the name matches its pattern of non-sensitive names, which includes redact. The result of this
# function, of netops.redaction.redact_secret_class_values and of the Helper
# _redact_labeled_values reaches every output of the redaction chain, so their names contain redact (1.0.19: result
# set over 2 GiB otherwise).
def labeled_redaction_spans(text: str) -> list[tuple[int, int]]:
    """The (start, end) of every value after a label of SECRET_VALUE_LABELS that classify names a secret, in text
    order and without overlap. An empty value, a value on the next line and a placeholder are none."""
    spans: list[tuple[int, int]] = []
    for label in _SECRET_VALUE_LABEL.finditer(text):
        position = skip_separators(text, label.end())
        if position >= len(text) or text[position] in "\r\n" or text.startswith(PLACEHOLDER_STARTS, position):
            continue
        start, end = token_at(text, position)
        line_start = text.rfind("\n", 0, start) + 1
        line_end = text.find("\n", end)
        line = text[line_start:len(text) if line_end < 0 else line_end]
        if (start < end and (not spans or spans[-1][1] <= start)
                and classify(text[line_start:start], text[start:end], line=line).verdict == "secret"):
            spans.append((start, end))
    return spans


def mask_labeled_secret_values(text: str, mask) -> str:
    """``text`` with every span of labeled_redaction_spans replaced by ``mask()`` (called in text order)."""
    spans = labeled_redaction_spans(text)
    if not spans:
        return text
    pieces, position = [], 0
    for start, end in spans:
        pieces += [text[position:start], mask()]
        position = end
    return "".join(pieces) + text[position:]


_PEM_BLOCK_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_BLOCK_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")


def _in_private_key(text: str, position: int) -> bool:
    """Whether ``position`` lies in the body of a PEM private key block (up to its END line or the end of text)."""
    begin = None
    for begin in _PEM_BLOCK_BEGIN.finditer(text, 0, position):
        pass
    if begin is None:
        return False
    end = _PEM_BLOCK_END.search(text, begin.end())
    return end is None or position < end.start()


_ENC_BEFORE = re.compile(r"\bENC(?:\s|\\[nrt])+\Z")
_ENC_SEPARATED = re.compile(r"\bENC(?:\s|\\[nrt])+")
_RUN_SEPARATOR = re.compile(r"\s|\\[nrt]")
_ENC_SECRET_LABEL = re.compile(r"(?i)(?:pass(?:word|wd|phrase)|secret|key|psk\w*|token|pwd)[\s:=]*\Z")
_ENC_FREE_TEXT_BEFORE = re.compile(r"(?i)\b(?:description|descr|comments?|alias|name|label|title|text)[ \t]+[\"']\Z")
_FORTINET_BLOCK_LINE = re.compile(r"(?im)^[ \t]*(?:config[ \t]+([^\r\n]+)|end[ \t]*(?=\r?$))")


def _enc_word(text: str, start: int, line_start: int, line_end: int) -> bool:
    """The run of characters at ``start`` follows ENC as a word, not as a FortiOS value (1.0.18, sanitize.FORTI_ENC): it
    has no base64 shape, no secret label stands before ENC, and its line goes on, or it is an address or the first
    word of a quoted free text."""
    before = _ENC_BEFORE.search(text, line_start, start)
    if before is None or re.search(r"[\r\n]|\\[nr]", before.group()):
        return False  # no ENC before it, or ENC ends its line and the value follows the line break
    run = re.match(r"\S+", text[start:line_end])
    value = run.group() if run else ""
    json_text = text.lstrip()[:1] in ("{", "[")
    if json_text:
        value = re.split(r'\\[nrt]|"', value, maxsplit=1)[0]
    if not value or _ENC_SHAPE.fullmatch(value) or _ENC_SECRET_LABEL.search(text, line_start, before.start()):
        return False
    rest = text[start + (run.end() if run else 0):line_end]
    if json_text:
        rest = re.split(r'\\[nrt]|"', rest, maxsplit=1)[0]
    return (bool(rest.strip()) or _FREE_TEXT_ENC(text, line_start, before.start())
            or _fact_kind(value) in ("ipv4", "ipv6"))


def _FREE_TEXT_ENC(text: str, line_start: int, enc_start: int) -> bool:
    return _ENC_FREE_TEXT_BEFORE.search(text, line_start, enc_start) is not None


def secret_at(text: str, position: int) -> bool:
    """Whether the character at ``position`` of ``text`` lies in the value of a secret class (also the body of a
    private key over several lines)."""
    if _in_private_key(text, position):
        return True
    start, end = token_at(text, position)
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end < 0 else line_end
    if "community" in text[line_start:line_end].lower():
        if any(low <= position < high for low, high in junos_snmp_communities(text)):
            return True
    enc = None
    for enc in _ENC_SEPARATED.finditer(text, line_start, start):
        pass
    if (enc is not None and not _RUN_SEPARATOR.search(text, enc.end(), start)
            and _enc_word(text, enc.end(), line_start, line_end)):
        return False
    line = text[line_start:line_end]
    prefix = text[line_start:start]
    section = ""
    if re.match(r"(?i)^[ \t]*set[ \t]+(?:community|name)[ \t]+", prefix):
        stack = []
        for match in _FORTINET_BLOCK_LINE.finditer(text, 0, line_start):
            if match[1]:
                stack.append(" ".join(match[1].lower().split()))
            elif stack:
                stack.pop()
        section = next((name for name in reversed(stack) if FORTINET_SNMP_SECTION.match(name)), "")
    return classify(prefix, text[start:end], line=line, section=section).verdict == "secret"
