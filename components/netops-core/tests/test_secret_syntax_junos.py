"""Junos dialect rules of secret values (netops_core.plugins.ju.disclosure.disclosure.secret_syntax_junos).

The dialect cases are synthetic one-line statements and texts.  The Helper config_read/config_diff/config_backup
paths that use the rules are tested in the Helper suite (test_config_junos_secret_syntax.py).  Every value is
synthetic (documentation addresses, invented names).
"""
import re

import pytest

from netops_core.plugins.ju.disclosure.disclosure import secret_syntax_junos as junos
from netops_core.secret_classes import BY_ID, CLASSES

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

M = junos.MASK


def masked(line, context=None, known=()):
    return junos.mask_line(line, context, known)


# ------------------------------------------------------------------------------------------- dialect rules

@pytest.mark.parametrize('line, expected', [
    # password hashes and login secrets
    ('set system root-authentication encrypted-password "$9$abc.DEF/ghi"',
     'set system root-authentication encrypted-password "<REDACTED>"'),
    ('set system login user user01 authentication encrypted-password "$6$salt$hash"',
     'set system login user user01 authentication encrypted-password "<REDACTED>"'),
    ('encrypted-password "$1$salt$hash"; ## SECRET-DATA', 'encrypted-password "<REDACTED>"; ## SECRET-DATA'),
    ('set system login user u authentication plain-text-password-value "Clear1"',
     'set system login user u authentication plain-text-password-value "<REDACTED>"'),
    # protocol keys: the key id, algorithm and key-chain name stay
    ('set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "$9$k1"',
     'set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "<REDACTED>"'),
    ('set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication simple-password "$9$k2"',
     'set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication simple-password "<REDACTED>"'),
    ('set protocols bgp group ebgp authentication-key "$9$k3"', 'set protocols bgp group ebgp authentication-key "<REDACTED>"'),
    ('set protocols bgp group ebgp authentication-key-chain BGP-KC', 'set protocols bgp group ebgp authentication-key-chain BGP-KC'),
    ('set protocols isis interface ge-0/0/0.0 level 2 hello-authentication-key "$9$k4"',
     'set protocols isis interface ge-0/0/0.0 level 2 hello-authentication-key "<REDACTED>"'),
    ('set protocols isis level 2 authentication-type md5', 'set protocols isis level 2 authentication-type md5'),
    ('set system ntp authentication-key 10 type md5 value "$9$k5"',
     'set system ntp authentication-key 10 type md5 value "<REDACTED>"'),
    ('set system ntp authentication-key 10 value ClearNtp1', 'set system ntp authentication-key 10 value <REDACTED>'),
    ('set system ntp server 192.0.2.123 key 10', 'set system ntp server 192.0.2.123 key 10'),
    ('set system ntp trusted-key 10', 'set system ntp trusted-key 10'),
    ('set security authentication-key-chains key-chain OSPF-KC key 1 secret "$9$k6" start-time "2026-1-1.00:00:00 +0000"',
     'set security authentication-key-chains key-chain OSPF-KC key 1 secret "<REDACTED>" start-time "2026-1-1.00:00:00 +0000"'),
    ('set interfaces irb unit 10 family inet address 198.51.100.6/24 vrrp-group 1 authentication-key "$9$k7"',
     'set interfaces irb unit 10 family inet address 198.51.100.6/24 vrrp-group 1 authentication-key "<REDACTED>"'),
    # SNMP: community and trap-group names are secrets, targets and clients are facts
    ('set snmp community public authorization read-only', 'set snmp community <REDACTED> authorization read-only'),
    ('set snmp community public clients 192.0.2.0/24', 'set snmp community <REDACTED> clients 192.0.2.0/24'),
    ('set snmp trap-group TRAPS targets 192.0.2.61', 'set snmp trap-group <REDACTED> targets 192.0.2.61'),
    ('set groups GLOBAL snmp community "ro comm" authorization read-only',
     'set groups GLOBAL snmp community "<REDACTED>" authorization read-only'),
    ('set snmp v3 snmp-community IDX1 community-name "$9$c1" security-name SN1',
     'set snmp v3 snmp-community IDX1 community-name "<REDACTED>" security-name SN1'),
    ('set snmp v3 usm local-engine user netops-ro authentication-sha authentication-key "$9$a1"',
     'set snmp v3 usm local-engine user netops-ro authentication-sha authentication-key "<REDACTED>"'),
    ('set snmp v3 usm local-engine user netops-ro privacy-aes128 privacy-password Clear2',
     'set snmp v3 usm local-engine user netops-ro privacy-aes128 privacy-password <REDACTED>'),
    ('set snmp v3 usm local-engine user netops-ro authentication-sha authentication-password Clear3',
     'set snmp v3 usm local-engine user netops-ro authentication-sha authentication-password <REDACTED>'),
    ('set snmp v3 usm local-engine user netops-ro privacy-aes128 privacy-key "$9$p1"',
     'set snmp v3 usm local-engine user netops-ro privacy-aes128 privacy-key "<REDACTED>"'),
    # BGP communities are routing facts
    ('set policy-options community BGP-COMM members 65000:100', 'set policy-options community BGP-COMM members 65000:100'),
    ('set policy-options policy-statement EXPORT term t1 then community add BGP-COMM',
     'set policy-options policy-statement EXPORT term t1 then community add BGP-COMM'),
    ('set policy-options policy-statement EXPORT term t1 from community BGP-COMM',
     'set policy-options policy-statement EXPORT term t1 from community BGP-COMM'),
    # AAA and pre-shared keys
    ('set system radius-server 192.0.2.50 secret "$9$r1"', 'set system radius-server 192.0.2.50 secret "<REDACTED>"'),
    ('set system radius-server 192.0.2.50 port 1812', 'set system radius-server 192.0.2.50 port 1812'),
    ('set system tacplus-server 192.0.2.51 secret "$9$t1"', 'set system tacplus-server 192.0.2.51 secret "<REDACTED>"'),
    ('set access profile P client C chap-secret "$9$c2"', 'set access profile P client C chap-secret "<REDACTED>"'),
    ('set security ike policy IKE-POL pre-shared-key ascii-text "$9$s1"',
     'set security ike policy IKE-POL pre-shared-key ascii-text "<REDACTED>"'),
    ('set security ike policy IKE-POL pre-shared-key hexadecimal "$9$s2"',
     'set security ike policy IKE-POL pre-shared-key hexadecimal "<REDACTED>"'),
    ('set security ike proposal P authentication-method pre-shared-keys',
     'set security ike proposal P authentication-method pre-shared-keys'),
    ('set security macsec connectivity-association CA pre-shared-key ckn abcd01 cak "$9$m1"',
     'set security macsec connectivity-association CA pre-shared-key ckn abcd01 cak "<REDACTED>"'),
    ('set security certificates local LOCAL load-key-file /var/tmp/local.key',
     'set security certificates local LOCAL load-key-file <REDACTED>'),
    (f'set security certificates local LOCAL "{_PEM_BEGIN} RSA PRIVATE KEY-----\\nMIIBOg\\n-----END RSA PRIVATE KEY-----\\n"',
     'set security certificates local LOCAL "<REDACTED>"'),
    # settings, lists and public material that look like secret labels
    ('set system login password format sha512', 'set system login password format sha512'),
    ('set system login password minimum-length 12', 'set system login password minimum-length 12'),
    ('set system authentication-order password', 'set system authentication-order password'),
    ('authentication-order [ password radius ];', 'authentication-order [ password radius ];'),
    ('set system services ssh root-login deny-password', 'set system services ssh root-login deny-password'),
    ('set system root-authentication ssh-ed25519 "ssh-ed25519 AAAAC3NzaFake user@host"',
     'set system root-authentication ssh-ed25519 "ssh-ed25519 AAAAC3NzaFake user@host"'),
    ('set security ssh-known-hosts host 192.0.2.9 rsa-key AAAAB3NzaFake', 'set security ssh-known-hosts host 192.0.2.9 rsa-key AAAAB3NzaFake'),
    # free text keeps its words; only a hash inside it is masked
    ('set interfaces ge-0/0/1 description "SNMP community and password lab"',
     'set interfaces ge-0/0/1 description "SNMP community and password lab"'),
    ('set interfaces ge-0/0/1 description "old hash $9$abc here"', 'set interfaces ge-0/0/1 description "old hash <REDACTED> here"'),
    ('set system login message "Authorized access only\\nsecret area"', 'set system login message "Authorized access only\\nsecret area"'),
    # a logged command keeps the rest of the line
    ("UI_CMDLINE_READ_LINE: User 'admin', command 'set snmp community public authorization read-only '",
     "UI_CMDLINE_READ_LINE: User 'admin', command 'set snmp community <REDACTED> authorization read-only '"),
    ("UI_CMDLINE_READ_LINE: User 'admin', command 'set system root-authentication plain-text-password-value Clear4 '",
     "UI_CMDLINE_READ_LINE: User 'admin', command 'set system root-authentication plain-text-password-value <REDACTED> '"),
], ids=lambda value: value[:60])
def test_one_statement_masks_only_the_secret_value(line, expected):
    result, count = masked(line)
    assert result == expected
    assert count == expected.count(M)


@pytest.mark.parametrize('line, context, expected', [
    ('community public {', ['snmp'], 'community <REDACTED> {'),
    ('community public {', None, 'community <REDACTED> {'),
    ('community public;', None, 'community <REDACTED>;'),
    ('community BGP-COMM members [ 65000:100 65000:200 ];', ['policy-options'],
     'community BGP-COMM members [ 65000:100 65000:200 ];'),
    ('community BGP-COMM members 65000:100;', None, 'community BGP-COMM members 65000:100;'),
    ('community add BGP-COMM;', ['policy-options', 'policy-statement', 'P', 'term', 't1', 'then'],
     'community add BGP-COMM;'),
    ('community BGP-COMM;', ['protocols', 'bgp', 'group', 'ebgp'], 'community BGP-COMM;'),
    ('trap-group TRAPS {', ['snmp'], 'trap-group <REDACTED> {'),
    ('targets 192.0.2.61;', ['snmp', 'trap-group', 'TRAPS'], 'targets 192.0.2.61;'),
    ('secret "$9$abc"; ## SECRET-DATA', ['system', 'radius-server', '192.0.2.50'], 'secret "<REDACTED>"; ## SECRET-DATA'),
    ('"$9$abc"; ## SECRET-DATA', ['security', 'certificates', 'local', 'L'], '"<REDACTED>"; ## SECRET-DATA'),
])
def test_hierarchical_statement_uses_its_context(line, context, expected):
    assert masked(line, context)[0] == expected


def test_known_secret_of_the_target_is_masked_everywhere():
    line = 'set interfaces ge-0/0/1 description "uplink Sesame-01 core"'
    assert masked(line, known=('Sesame-01',)) == ('set interfaces ge-0/0/1 description "uplink <REDACTED> core"', 1)


def test_hierarchical_text_with_snmp_context_and_multi_line_private_key():
    text = ('## Last commit: 2026-12-05 10:00:00 UTC by user01\n'
            'version 26.2R1.7;\n'
            'system {\n'
            '    host-name host02;\n'
            '    root-authentication {\n'
            '        encrypted-password "$9$abc"; ## SECRET-DATA\n'
            '    }\n'
            '}\n'
            'security {\n'
            '    certificates {\n'
            '        local {\n'
            f'            LOCAL "{_PEM_BEGIN} RSA PRIVATE KEY-----\n'
            'MIIFAKEpemBodyNOTREAL\n'
            '-----END RSA PRIVATE KEY-----\n'
            '"; ## SECRET-DATA\n'
            '        }\n'
            '    }\n'
            '}\n'
            'snmp {\n'
            '    community public {\n'
            '        authorization read-only;\n'
            '        clients {\n'
            '            192.0.2.0/24;\n'
            '        }\n'
            '    }\n'
            '    trap-group TRAPS {\n'
            '        targets {\n'
            '            192.0.2.61;\n'
            '        }\n'
            '    }\n'
            '}\n'
            'policy-options {\n'
            '    community BGP-COMM members 65000:100;\n'
            '}\n')
    result, count = junos.mask_text(text)
    assert result.splitlines() == [
        '## Last commit: 2026-12-05 10:00:00 UTC by user01', 'version 26.2R1.7;', 'system {', '    host-name host02;',
        '    root-authentication {', '        encrypted-password "<REDACTED>"; ## SECRET-DATA', '    }', '}',
        'security {', '    certificates {', '        local {', '            LOCAL "<REDACTED>', '<REDACTED>',
        '<REDACTED>', '<REDACTED>"; ## SECRET-DATA', '        }', '    }', '}',
        'snmp {', '    community <REDACTED> {', '        authorization read-only;', '        clients {',
        '            192.0.2.0/24;', '        }', '    }', '    trap-group <REDACTED> {', '        targets {',
        '            192.0.2.61;', '        }', '    }', '}',
        'policy-options {', '    community BGP-COMM members 65000:100;', '}']
    assert count == 7 and 'MIIFAKE' not in result and 'public' not in result and 'TRAPS' not in result


def test_comparison_text_keeps_signs_and_masks_the_snmp_header_path():
    text = ('[edit snmp community public]\n'
            '+    clients 192.0.2.0/24;\n'
            '[edit snmp]\n'
            '+   community private {\n'
            '+       authorization read-write;\n'
            '+   }\n'
            '[edit policy-options]\n'
            '-   community BGP-COMM members 65000:100;\n')
    result, count = junos.mask_text(text)
    assert result.splitlines() == [
        '[edit snmp community <REDACTED>]', '+    clients 192.0.2.0/24;', '[edit snmp]',
        '+   community <REDACTED> {', '+       authorization read-write;', '+   }', '[edit policy-options]',
        '-   community BGP-COMM members 65000:100;']
    assert count == 2


def _pending(syntax):
    """A form the taxonomy still assigns to a package (strict xfail in test_secret_class_canaries.py)."""
    return bool(syntax.package)


def test_taxonomy_forms_of_junos_are_masked_by_the_dialect_rules():
    forms = [(item.id, syntax.form) for item in CLASSES for syntax in item.syntax
             if syntax.platform == 'junos' and '{secret}' in syntax.form and not _pending(syntax)
             and item.id not in ('ipsec-sa-key', 'known-target-secret')]
    assert len(forms) >= 12
    for number, (class_id, form) in enumerate(forms):
        value = 'Kcjunos%02dQv' % number
        result, count = masked(form.replace('{secret}', value))
        assert value not in result and count >= 1, (class_id, form, result)
    assert {class_id for class_id, _ in forms} >= {'password-hash', 'protocol-key', 'snmp-community', 'snmp-v3-key',
                                                  'psk', 'aaa-shared-secret'}
    assert BY_ID['snmp-community']


def test_no_junos_taxonomy_form_is_pending():
    # The P0a r3 form `pre-shared-key cak "v"` without `ckn` is a dialect rule now (integration N4); every Junos form
    # of the taxonomy goes through test_taxonomy_forms_of_junos_are_masked_by_the_dialect_rules and the public chain.
    assert [syntax.form for item in CLASSES for syntax in item.syntax
            if syntax.platform == 'junos' and _pending(syntax)] == []


@pytest.mark.parametrize('line, expected', [
    # MACsec CAK without a CKN (integration N4): the value, not the word `cak`.
    ('set security macsec connectivity-association CA pre-shared-key cak "$9$m2"',
     'set security macsec connectivity-association CA pre-shared-key cak "<REDACTED>"'),
    ('set security macsec connectivity-association CA pre-shared-key cak ClearCak1',
     'set security macsec connectivity-association CA pre-shared-key cak <REDACTED>'),
    ('pre-shared-key cak ClearCak2;', 'pre-shared-key cak <REDACTED>;'),
    # Statements and names that end in -key, -secret or -password are not secret keywords (review W4 1).
    ('set forwarding-options enhanced-hash-key family inet layer-3', None),
    ('set forwarding-options hash-key family inet layer-3', None),
    ('set policy-options prefix-list api-key 192.0.2.10/32', None),
    ('set policy-options prefix-list radius-secret 192.0.2.11/32', None),
    ('set firewall family inet filter lab-password term t1 then accept', None),
    # ENC is FortiOS syntax, not Junos (review W4 2).
    ('set security address-book global address ENC 192.0.2.5/32', None),
    ('set vlans ENC vlan-id 30', None),
    ('set interfaces ge-0/0/1 description "ENC uplink"', None),
    # The closed list of compound secret keywords still masks its value.
    ('set interfaces pp0 unit 0 ppp-options chap default-chap-secret ClearChap1',
     'set interfaces pp0 unit 0 ppp-options chap default-chap-secret <REDACTED>'),
    ('set interfaces pp0 unit 0 ppp-options pap local-password ClearPap1',
     'set interfaces pp0 unit 0 ppp-options pap local-password <REDACTED>'),
], ids=lambda value: str(value)[:60])
def test_junos_review_forms(line, expected):
    result, count = masked(line)
    assert result == (line if expected is None else expected)
    assert count == result.count(M)


# Keywords absent from _COMPOUND: they are _DIRECT keywords, so the
# value is masked without the $9$ form too, in a set line, a logged command and the hierarchical configuration.
DIRECT_KEYWORDS = (
    (('snmp', 'v3', 'usm', 'local-engine', 'user u1', 'authentication-sha'), 'authentication-password'),
    (('snmp', 'v3', 'usm', 'local-engine', 'user u1', 'privacy-aes128'), 'privacy-password'),
    (('protocols', 'isis', 'interface ge-0/0/0.0', 'level 2'), 'hello-authentication-key'),
    (('protocols', 'ospf', 'area 0.0.0.0', 'interface ge-0/0/0.0', 'authentication'), 'simple-password'),
)


@pytest.mark.parametrize('blocks, keyword', DIRECT_KEYWORDS, ids=lambda value: value if isinstance(value, str) else '')
def test_typed_keywords_mask_a_clear_value_in_commands_logs_and_configuration(blocks, keyword):
    assert keyword in junos._DIRECT
    value = 'ClearValue%sQ' % len(keyword)
    path = ' '.join(blocks)
    assert masked('set %s %s %s' % (path, keyword, value)) == ('set %s %s %s' % (path, keyword, M), 1)
    logged = "UI_CMDLINE_READ_LINE: User 'admin', command 'set %s %s %s '"
    assert masked(logged % (path, keyword, value)) == (logged % (path, keyword, M), 1)
    assert masked('%s "%s";' % (keyword, value), path.split())[0] == '%s "%s";' % (keyword, M)
    text = ''.join('%s%s {\n' % ('    ' * depth, block) for depth, block in enumerate(blocks))
    text += '%s%s %s;\n' % ('    ' * len(blocks), keyword, value)
    text += ''.join('%s}\n' % ('    ' * depth) for depth in reversed(range(len(blocks))))
    result, count = junos.mask_text(text)
    assert value not in result and count == 1
    assert result == text.replace(value, M)


def test_the_docstring_table_names_every_direct_and_compound_keyword():
    # The table of the module docstring and the keyword sets agree.
    table = [row for row in junos.__doc__.splitlines() if row.startswith("| ") and not row.startswith("| syntax")]
    spans = re.findall(r"``(.+?)``", "\n".join(table))
    documented = {word for span in spans for word in re.findall(r"[a-z][a-z-]*", span)}
    missing = (junos._DIRECT | junos._COMPOUND) - documented
    assert not missing, sorted(missing)
