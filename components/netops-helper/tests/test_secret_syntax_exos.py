"""ExtremeXOS / Switch Engine dialect rules of the secret classes (secret_syntax.exos, redaction version 2).

Three levels, all on the real code path:

* the rules of ``mask_command`` and ``Masker``: each EXOS syntax of netops_core.secret_classes loses its value, the
  lines around it and every network fact (addresses, VLANs, VRs, neighbours, policies, system id, NTP and syslog
  servers, descriptions, banners) stay, and the explicit exceptions (key id, user-key, password-policy ...) are no
  value;
* the configuration consumer ``config_exos.StreamRedactor`` over every real EXOS ``show configuration`` fixture of
  this tree (Helper, Admin golden, Auditor rule fixtures): each line comes back, a changed line differs from its
  input only by values replaced with ``<REDACTED>``, and no secret of the fixture remains;
* ``config_read`` through the engine with the fake SSH transport of test_config_exos_public: a real capture with
  every EXOS secret form appended. No form of a marker (test_secret_canaries.canary_forms) may reach the answer,
  the page cache (stored snapshot), the text behind ``content_sha256``, the audit or the saved snapshot and backup
  records; the network facts reach the answer unchanged.

Switch Engine 5320/4220 configuration snapshots (Auditor ``exos-switch-engine/``) are not in this tree; the
Switch Engine CLI shares the ExtremeXOS syntax of the forms below.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

import pytest

from netops_core.audit import Recorder
from netops_core.secret_classes import CLASSES
import netops_helper.audit as audit
from netops_helper import configuration, engine
from netops_core.plugins.xt.disclosure import config_exos, config_exos_adapter as adapter
from netops_core.plugins.xt.disclosure import secret_syntax_exos as syntax
from test_secret_canaries import canary_forms
import test_config_exos_public as public
from test_config_exos_public import env  # noqa: F401  (pytest fixture)

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

R = syntax.MASK
COMPONENTS = Path(__file__).resolve().parents[2]
HELPER_FIXTURES = Path(__file__).parent / "fixtures" / "real" / "exos" / "switch-config-20261118"
AUDITOR_FIXTURES = COMPONENTS / "netops-auditor" / "tests" / "fixtures"
GOLDEN = COMPONENTS / "netops-admin" / "tests" / "golden" / "exos" / "33.7.1.6-patch1-11"
# The Auditor rule fixtures that are configurations (a few hold a saved/running diff or a port listing instead).
REAL_CONFIGURATIONS = sorted(path for path in [
    HELPER_FIXTURES / "x440-running.out", HELPER_FIXTURES / "vm-running.out",
    *GOLDEN.glob("*/show-configuration/*.conf"),
    AUDITOR_FIXTURES / "exos_clean.conf", AUDITOR_FIXTURES / "secret_canary_exos.conf",
    *AUDITOR_FIXTURES.glob("rules/exos.*/*.conf"),
] if path.read_text().lstrip().startswith(("#", "configure ", "create ", "enable ", "disable "))
    and re.search(r"(?m)^(?:configure|create|enable|disable) ", path.read_text()))


# ---------------------------------------------------------------------------------------------------------------
# The rules
# ---------------------------------------------------------------------------------------------------------------

# IS-IS passwords (review W3 1): the value ends before the level and the SNP options, which are protocol facts.
ISIS = (
    ('configure isis vlan v-core hello-password encrypted hmac-md5 "#$QUFBQQ==" level 2',
     "configure isis vlan v-core hello-password encrypted hmac-md5 %s level 2" % R),
    ('configure isis vlan v-core hello-password encrypted simple "#$QUJDRA==" level 1',
     "configure isis vlan v-core hello-password encrypted simple %s level 1" % R),
    ("configure isis vlan all hello-password simple KdIsisHello level 2",
     "configure isis vlan all hello-password simple %s level 2" % R),
    ('configure isis area a1 area-password encrypted simple "#$QUFBQg==" authenticate-snp tx-only',
     "configure isis area a1 area-password encrypted simple %s authenticate-snp tx-only" % R),
    ('configure isis area a1 domain-password encrypted hmac-md5 "#$QUFBQw==" authenticate-snp',
     "configure isis area a1 domain-password encrypted hmac-md5 %s authenticate-snp" % R),
)
RULES = [
    # accounts
    # a quoted account value keeps its quotes (the line keeps the syntax of the switch)
    ('configure account admin encrypted "$5$abc$def"', 'configure account admin encrypted "%s"' % R),
    ('create account admin ops encrypted "x1"', 'create account admin ops encrypted "%s"' % R),
    ('create account admin ops encrypted "%s"' % R, 'create account admin ops encrypted "%s"' % R),
    ('create account user fixture-user "[fixture-opaque]"', 'create account user fixture-user "%s"' % R),
    ("create account lawful-intercept li1 v1", "create account lawful-intercept li1 " + R),
    ("configure account svc password old1 new2", "configure account svc password " + R),
    # `configure account <name> {encrypted} {<password>}` (EXOS command reference): the password right after the name
    ("configure account svc KcExosClear1", "configure account svc " + R),
    ('configure account "svc" "Kc Exos Clear 2"', 'configure account "svc" "%s"' % R),
    ("configure account admin encrypted", None),
    ("configure account admin password-policy min-length 8", None),
    ("create account user operator KcExosClear3", "create account user operator " + R),
    ("create account admin operator", None),
    ("configure account all password-policy char-validation all-char-groups", None),
    # SNMP communities: v1/v2c, snmpv3 index and name, trap receivers
    ("configure snmp add community readonly v1", "configure snmp add community readonly " + R),
    ('configure snmp add community readwrite encrypted "#$Zm9v"', "configure snmp add community readwrite encrypted " + R),
    ("configure snmp delete community readonly all", None),
    ("configure snmpv3 add community office-index name office-read user v1v2c_ro",
     "configure snmpv3 add community %s name %s user v1v2c_ro" % (R, R)),
    ('configure snmpv3 add community "private" encrypted name "#$abc==" user "v1v2c_rw"',
     'configure snmpv3 add community %s encrypted name %s user "v1v2c_rw"' % (R, R)),
    ("configure snmpv3 add community hex 70:75:62 name office-read user v1v2c_ro",
     "configure snmpv3 add community hex %s name %s user v1v2c_ro" % (R, R)),
    ("disable snmpv3 community sample-index", "disable snmpv3 community " + R),
    ("configure snmp add trapreceiver 192.0.2.9 community trapcomm from 192.0.2.2 vr VR-Mgmt",
     "configure snmp add trapreceiver 192.0.2.9 community %s from 192.0.2.2 vr VR-Mgmt" % R),
    # SNMPv3 keys: the value after the algorithm and its key size
    ("configure snmpv3 add user canary authentication sha v1 privacy aes 256 v2",
     "configure snmpv3 add user canary authentication sha %s privacy aes 256 %s" % (R, R)),
    ("configure snmpv3 add user u1 authentication md5 v1 privacy v2 volatile",
     "configure snmpv3 add user u1 authentication md5 %s privacy %s volatile" % (R, R)),
    ('configure snmpv3 add user "admin" authentication encrypted sha "#$xx" privacy encrypted aes 128 "#$yy"',
     'configure snmpv3 add user "admin" authentication encrypted sha %s privacy encrypted aes 128 %s' % (R, R)),
    ("configure snmpv3 engine-id 03:00:00:5e:00:53:01", None),
    ('configure snmpv3 add target-params "p1" user "u1" mp-model snmpv2c sec-model snmpv2c sec-level noauth', None),
    # RADIUS and TACACS+
    ('configure radius mgmt-access primary server 192.0.2.50 1812 client-ip 192.0.2.2 vr VR-Mgmt shared-secret '
     'encrypted "v"', "configure radius mgmt-access primary server 192.0.2.50 1812 client-ip 192.0.2.2 vr VR-Mgmt "
                      "shared-secret encrypted " + R),
    ("configure tacacs primary server 192.0.2.51 49 client-ip 192.0.2.2 vr VR-Mgmt shared-secret v",
     "configure tacacs primary server 192.0.2.51 49 client-ip 192.0.2.2 vr VR-Mgmt shared-secret " + R),
    ("  Shared secret : #$QUFB==", "  Shared secret : " + R),
    # NTP, OSPF, VRRP, BGP, MACsec, IS-IS, LDAP keys; the key id stays
    ('configure ntp key 1 md5 "v"', "configure ntp key 1 md5 " + R),
    ("create ntp key 5 sha256 v", "create ntp key 5 sha256 " + R),
    ("configure ntp key 2 trusted", None),
    ("configure ntp server add 192.0.2.123 key 1 vr VR-Mgmt", None),
    ('configure ospf vlan v10 authentication encrypted md5 1 "v"', "configure ospf vlan v10 authentication "
                                                                 "encrypted md5 1 " + R),
    ("configure ospf vlan v10 authentication simple-password v", "configure ospf vlan v10 authentication "
                                                               "simple-password " + R),
    ("configure ospf vlan v10 authentication md5 1", None),
    ("configure ospf vlan v10 authentication none", None),
    ("enable ntp authentication", None),
    ("configure vrrp vlan v10 vrid 1 authentication simple-password v",
     "configure vrrp vlan v10 vrid 1 authentication simple-password " + R),
    ('configure vrrp vlan v10 vrid 1 authentication simple-password "v"',
     'configure vrrp vlan v10 vrid 1 authentication simple-password "%s"' % R),
    ('configure ospf vlan v10 authentication encrypted simple-password "v"',
     'configure ospf vlan v10 authentication encrypted simple-password "%s"' % R),
    ('configure bgp neighbor 192.0.2.1 password encrypted "v"', 'configure bgp neighbor 192.0.2.1 password encrypted "%s"' % R),
    ('configure bgp peer-group PG1 password "v"', 'configure bgp peer-group PG1 password "%s"' % R),
    ("configure bgp neighbor 192.0.2.1 route-policy in RP-IN", None),
    ("configure macsec connectivity-association ca1 pre-shared-key ckn 0102 cak encrypted v",
     "configure macsec connectivity-association ca1 pre-shared-key ckn 0102 cak encrypted " + R),
    ('configure isis area a1 area-password encrypted simple "v"', "configure isis area a1 area-password encrypted "
                                                                 "simple " + R),
    ("configure ldap domain d1 bind-user u1 bind-password v", "configure ldap domain d1 bind-user u1 bind-password " + R),
    *ISIS,
    ("configure bgp neighbor 192.0.2.1 password none", None),
    # network login, SSH keys
    ('create netlogin local-user "u1" encrypted "#$abcd" vlan-vsa untagged v10',
     'create netlogin local-user "u1" encrypted %s vlan-vsa untagged v10' % R),
    ("configure ssh2 key pregenerated v", "configure ssh2 key pregenerated " + R),
    ("create sshd2 user-key example-key01 AAAAB3NzaC1yc2EAAAADAQABAAABAQ", None),
    ('create sshd2 user-key canary-key ssh-rsa-AAAA comment "ops laptop"', None),
    ("configure vlan guest-password tag 10", None),
    ("create vlan uplink-secret tag 11", None),
    ("configure sshd2 user-key example-key01 add user operator01", None),
    # hashes and logged values anywhere
    ('configure snmp sysContact "see $6$salt$hash"', 'configure snmp sysContact "see %s"' % R),
    ("<Warn:SNMP.Master.AuthFail> SNMP Master Agent: Authentication failure, bad community name (public) from "
     "192.0.2.5", "<Warn:SNMP.Master.AuthFail> SNMP Master Agent: Authentication failure, bad community name (%s) "
                  "from 192.0.2.5" % R),
    # network facts and words that only look like secret labels
    ("configure iproute add default 192.0.2.254 vr VR-Default", None),
    ("configure iproute add 198.51.100.0/24 192.0.2.1 vr VR-Blue", None),
    ("configure vr VR-Blue add vlan v20", None),
    ("configure ospf add vlan v-uplink area 0.0.0.0", None),
    ("configure isis area a1 system-id 0011.2233.4455", None),
    ("configure syslog add 192.0.2.9:514 vr VR-Mgmt local0", None),
    ("configure sntp-client primary 192.0.2.1", None),
    ('configure vlan v10 description "community password key secret"', None),
    ('configure banner after-login "Welcome password"', None),
    ("configure access-list zone SYSTEM application Snmp application-priority 17", None),
    ("configure ssl certificate pregenerated", None),
]


@pytest.mark.parametrize("line, expected", RULES, ids=[line[:60] for line, _ in RULES])
def test_a_rule_masks_only_the_value(line, expected):
    masked, count = syntax.mask_command(line)
    assert masked == (line if expected is None else expected)
    assert count == (0 if expected is None else masked.count(R))


EXOS_FORMS = [(item.id, index, form.form) for item in CLASSES for index, form in enumerate(item.syntax)
              if form.platform == "exos" and item.id != "known-target-secret"]


@pytest.mark.parametrize("case", EXOS_FORMS, ids=lambda case: "%s-%d" % case[:2])
def test_every_exos_form_of_the_taxonomy_loses_its_value(case):
    class_id, index, form = case
    value = "KdW3%s%02dQx" % (re.sub(r"[^a-z]", "", class_id)[:8], index)
    masker = syntax.Masker()
    text = "\n".join(masker.line(line) for line in form.replace("{secret}", value).split(" / ")).encode()
    assert not [name for name, needle in canary_forms(value) if needle and needle in text], (form, text)
    assert masker.count >= 1


def test_blocks_mask_the_key_lines_and_keep_headers_and_certificates():
    masker = syntax.Masker()
    lines = ["configure ssh2 key pregenerated", "AAAA0123", "BBBB/+==", "enable ssh2",
             f"{_PEM_BEGIN} RSA PRIVATE KEY-----", "Proc-Type: 4,ENCRYPTED", "MIIEbody",
             "-----END RSA PRIVATE KEY-----", "disable telnet",
             "-----BEGIN CERTIFICATE-----", "MIIcertificate", "-----END CERTIFICATE-----"]
    shown = [masker.line(line) for line in lines]
    assert shown == ["configure ssh2 key pregenerated", R, R, "enable ssh2", f"{_PEM_BEGIN} RSA PRIVATE KEY-----", R, R,
                     "-----END RSA PRIVATE KEY-----", "disable telnet", "-----BEGIN CERTIFICATE-----",
                     "MIIcertificate", "-----END CERTIFICATE-----"]
    assert masker.count == 2 and not masker.open
    masker.line(f"{_PEM_BEGIN} EC PRIVATE KEY-----")
    assert masker.open


def test_known_values_are_masked_longest_first():
    assert syntax.mask_values("vlan secret-one and secret", ("secret", "secret-one", "")) == (
        "vlan %s and %s" % (R, R), 2)


# ---------------------------------------------------------------------------------------------------------------
# The consumer over every real EXOS configuration of the tree
# ---------------------------------------------------------------------------------------------------------------

def _consume(data):
    redactor = config_exos.StreamRedactor((), "all")
    try:
        redactor.feed(data)
        content, hidden, count = redactor.finish()
        return content.page(0, content.total)[0], count, redactor.summary()
    finally:
        redactor.close()


def _only_values_replaced(before, after):
    """``after`` equals ``before`` except for values that ``<REDACTED>`` replaced (each replaces a non-empty run)."""
    pattern = "".join(".+?" if part == R else re.escape(part) for part in re.split("(" + re.escape(R) + ")", after))
    return re.fullmatch(pattern, before, re.S) is not None


@pytest.mark.parametrize("path", REAL_CONFIGURATIONS, ids=lambda path: str(path.relative_to(COMPONENTS)))
def test_real_configuration_comes_back_with_only_secret_values_masked(path):
    raw = path.read_bytes()
    text, count, summary = _consume(raw)
    before = raw.decode("utf-8").replace("\r\n", "\n").split("\n")
    after = text.split("\n")
    assert len(after) == len(before) + (0 if raw.endswith(b"\n") else 1)
    changed = [(old, new) for old, new in zip(before, after) if old != new]
    assert all(_only_values_replaced(old, new) for old, new in changed), changed
    assert count == sum(new.count(R) for _, new in changed) == summary["credential_redactions"]
    assert summary["unverified_count"] == 0 and summary["unverified_fields"] == []
    assert "SECRET-DATA" not in text and "[fixture-opaque]" not in text
    for number in (1, 2, 3, 4, 5, 8, 9, 10, 11):
        assert "CANARY-SECRET-EXOS-%02d" % number not in text
    if path.name == "secret_canary_exos.conf":
        # an SSH user public key and its comment are not secrets (public-key exception)
        assert "create sshd2 user-key canary-key ssh-rsa-CANARY-SECRET-EXOS-06" in text
        assert count == 10


def test_real_fixtures_cover_the_secret_syntax_of_the_auditor_rules():
    secrets = [line for path in REAL_CONFIGURATIONS for line in path.read_text().splitlines() if "SECRET-DATA" in line]
    assert len(secrets) >= 6
    for line in secrets:
        masked, count = syntax.mask_command(line)
        assert count and "SECRET-DATA" not in masked, line


# ---------------------------------------------------------------------------------------------------------------
# End to end: config_read with the fake transport, every sink
# ---------------------------------------------------------------------------------------------------------------

FACTS = (
    "create vlan v-uplink tag 30",
    "configure vlan v-uplink ipaddress 192.0.2.33 255.255.255.224",
    "configure vr VR-Blue add vlan v-uplink",
    "configure iproute add 198.51.100.0/24 192.0.2.62 vr VR-Blue",
    "configure ospf add vlan v-uplink area 0.0.0.0",
    "configure bgp neighbor 192.0.2.34 remote-as 65010",
    "configure bgp neighbor 192.0.2.34 route-policy in RP-IN",
    "configure isis area a1 system-id 0011.2233.4455",
    "configure ntp server add 192.0.2.123 key 4 vr VR-Mgmt",
    "configure syslog add 192.0.2.9:514 vr VR-Mgmt local0",
    'configure vlan v-uplink description "uplink to core"',
    'configure banner after-login "Authorized use only"',
)


def _secret_lines():
    found = []
    for class_id, index, form in EXOS_FORMS:
        if form.startswith(("<", "Shared secret")):
            continue  # a log line and a show radius field: read paths, test_secret_class_canaries
        # The core form of a canary (value[4:-4]) must not be a word of the syntax itself (`password`).
        value = "KdW3%02d%sQx" % (index, re.sub(r"[^a-z]", "", class_id)[:8])
        found.append((value, form.replace("{secret}", value).replace(" / ", "\n")))
    return found


def _leaks(sinks, values):
    return ["%s as %s" % (sink, name) for value in values for sink, data in sorted(sinks.items())
            for name, needle in canary_forms(value) if needle and needle in data]


def test_config_read_sinks_carry_no_exos_secret_and_keep_the_network_facts(env, tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "_RECORDER", Recorder(path, "helper"))
    monkeypatch.setattr(engine, "record", audit.record)
    secrets = _secret_lines()
    base = (HELPER_FIXTURES / "x440-running.out").read_text()
    config = base + "".join(line + "\n" for line in FACTS) + "".join(text + "\n" for _, text in secrets)
    config += "".join(line + "\n" for line, _ in ISIS)
    auth = public._auth(env)
    public._wire(env, public.Wire(config=config.encode()))
    first = public._read(auth, limit=48000)
    pages, page = [first], first
    while page["next_offset"] is not None:
        page = public._read(auth, snapshot_id=first["snapshot_id"], offset=page["next_offset"], limit=48000)
        pages.append(page)
    text = "".join(item["untrusted_device_output"] for item in pages)
    assert first["redaction_profile"] == adapter.PROFILE and first["capture_complete"] is True
    assert first["content_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    for line, expected in ISIS:
        assert expected + "\n" in text and line not in text, expected
    stored = configuration._SNAPSHOTS[first["snapshot_id"]]
    cached = stored.text.page(0, stored.text.total)[0]
    assert cached == text
    sinks = {"answer": json.dumps(pages).encode(), "cache": cached.encode(),
             "content_sha256-input": text.encode(), "audit": path.read_bytes() if path.exists() else b""}
    for origin in (None, "backup"):
        started = "2026-01-01T00:00:00Z" if origin == "backup" else None
        sinks["saved-%s" % (origin or "snapshot")] = configuration._encode_saved_snapshot(
            stored, "w3-target", first["snapshot_id"], "2026-01-01T00:00:01Z", origin=origin, started=started)
    assert not _leaks(sinks, [value for value, _ in secrets])
    for fact in FACTS + ("enable ssh2", "disable telnet", "create vlan \"host07\"", "configure vlan host07 tag 30"):
        assert fact + "\n" in text, fact
    assert first["credential_redactions"] >= len(secrets) and first["unverified_count"] == 0
