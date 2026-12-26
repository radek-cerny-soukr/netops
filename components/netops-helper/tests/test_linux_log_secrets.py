"""Key material that programs of a systemd service print into its log, read with both Linux log queries.

Every row was measured on Debian 13 (2026-12-23, unless marked "source" or "derived") with synthetic keys: `journalctl -u`
and `systemctl status` of a unit that ran the program, the second group the message of the program itself; the host name is
generic. "Derived" rows were not measured: they combine the forms of measured rows. chrony, ntpsec and net-snmp name only
the line and the key number of a broken key file; those rows show that they stay unchanged.
"""
import random
import re
import time
from dataclasses import replace

import pytest

from conftest import _target
from netops_core import security_modes
from netops_core.disclosure_strict import project
from netops_helper import disclosure, engine, plugin_host, read_visibility
from netops_helper.query_catalog import READ_QUERIES
from netops_helper.sanitize import redact_device_log

SERVICE = "keys.service"
QUERIES = {"service_logs_recent": "journalctl --no-pager -u keys.service --since -1h",
           "service_status": "systemctl --no-pager --full status keys.service"}
HEX = "00112233445566778899aabbccddeeff"
# Synthetic values, split so that secret scanners do not flag them.
PRIVATE = "UHludGhldGljUHJpdmF0ZUtl" + "eUZvckxvZ1Byb2JlMHE="
SHARED = "U3ludGhldGljUHJlc2hhcmVk" + "Rm9yTG9nUHJvYmUwMDI="
PUBLIC, PEER = "M2OCHkY/2ncSZ/SyyN+Cwb42SphpFr9psQBk6flxgDQ=", "A96ZMEB+WDQ5RnX/8dMQPzdWgodTHIe3LKZRVe9MBjo="
STATE = "/usr/sbin/ip xfrm state add src 192.0.2.1 dst 192.0.2.2 proto esp spi 0x100 mode transport "


def journal(program, text):
    return "Dec 23 06:05:33 host01 %s[1908]: %s" % (program, text)


def process(command):
    return "    Process: 1889 ExecStart=%s (code=exited, status=0/SUCCESS)" % command


# name: (row with {0}, {1} for the secrets, secrets)
SECRETS = {
    "xfrm-argv-enc": (process(STATE + "enc cbc(aes) 0x{0}"), [HEX]),
    "xfrm-argv-aead": (process(STATE + "aead rfc4106(gcm(aes)) 0x{0} 128"), [HEX + "01020304"]),
    "xfrm-argv-both": (process(STATE + "enc cbc(aes) 0x{0} auth-trunc hmac(sha256) 0x{1} 96"), [HEX, HEX * 2]),
    "xfrm-argv-text": (process(STATE + "enc cbc(aes) {0}"), ["sixteen-byte-key"]),
    "xfrm-argv-sudo": (journal("sudo", "    root : PWD=/ ; USER=root ; COMMAND=" + STATE + "enc cbc(aes) 0x{0}"), [HEX]),
    "xfrm-state-enc": (journal("ip", "        enc cbc(aes) 0x{0}"), [HEX]),
    "xfrm-state-auth": (journal("ip", "        auth-trunc hmac(sha256) 0x{0} 96"), [HEX * 2]),
    "xfrm-state-aead": (journal("ip", "        aead rfc4106(gcm(aes)) 0x{0} 128"), [HEX + "01020304"]),
    "xfrm-continuation": ("        enc cbc(aes) 0x{0}", [HEX]),
    "wg-private": (journal("wg", "PrivateKey = {0}"), [PRIVATE]),
    "wg-preshared": (journal("wg", "PresharedKey = {0}"), [SHARED]),
    "wg-continuation": ("PresharedKey = {0}", [SHARED]),
    "wg-bad-key": (journal("wg-quick", "Key is not the correct length or format: `{0}'"), [PRIVATE[:-5]]),
    "wg-misspelled": (journal("wg-quick", "Line unrecognized: `PrivatKey={0}'"), [PRIVATE]),
    "wg-misspelled-name": (journal("wg-quick", "Line unrecognized: `Privat={0}'"), [PRIVATE]),
    "wg-dump-interface": (journal("wg", "{0}        " + PUBLIC + "        42560        off"), [PRIVATE]),
    "wg-dump-peer": (journal("wg", "wgz        " + PEER + "        {0}        192.0.2.77:51820        "
                                   "192.0.2.10/32        0        0        0        off"), [SHARED]),
    "radius-prefix": (journal("freeradius", "/etc/freeradius/3.0/clients.conf[1]: Expecting section start brace '{{' "
                                            'after "192.0.2.0/24 {0}"'), ["SynthRadius2"]),
    "radius-address": (journal("freeradius", "/etc/freeradius/3.0/clients.conf[1]: Expecting section start brace '{{' "
                                             'after "192.0.2.5 {0}"'), ["SynthRadius3"]),
    "radius-secret": (journal("freeradius", "/etc/freeradius/3.0/clients.conf[3]: Expecting section start brace '{{' "
                                            'after "secret {0}"'), ["SynthRadius4"]),
}


def unrecognized(line):
    return journal("wg-quick", "Line unrecognized: `" + line + "'")


def clients(line, number=1):
    return journal("freeradius", "/etc/freeradius/3.0/clients.conf[%d]: Expecting section start brace '{{' after \"%s\""
                                 % (number, line))


# The same programs with other spellings of the broken line. `wg` drops every blank of the line before it prints it,
# FreeRADIUS the quotes around the second word. Rows marked "source" follow the source code of the measured version
# (iproute2 6.15.0 ip/ipxfrm.c, wireguard-tools 1.0.20210914 src/show.c), the others were measured on 2026-12-23.
SECRETS |= {
    "wg-private-no-equals": (unrecognized("PrivateKey{0}"), [PRIVATE]),
    "wg-preshared-no-equals": (unrecognized("PresharedKey{0}"), [SHARED]),
    "wg-misspelled-no-equals": (unrecognized("Privat{0}"), [PRIVATE]),
    "wg-no-equals-no-padding": (unrecognized("PrivateKey{0}"), [PRIVATE[:-1]]),
    "wg-no-equals-semicolon": (unrecognized("PrivateKey{0}"), [PRIVATE + ";"]),
    "wg-colon": (unrecognized("PrivateKey:{0}"), [PRIVATE]),
    "wg-only-key": (unrecognized("{0}"), [PRIVATE]),
    "wg-quoted-name": (unrecognized("'PrivateKey'={0}"), [PRIVATE]),
    "wg-quoted-key-no-equals": (unrecognized("PrivateKey'{0}"), [PRIVATE + "'"]),
    "wg-bad-key-quoted": (journal("wg-quick", "Key is not the correct length or format: `'{0}''"), [PRIVATE]),
    "wg-continuation-no-equals": ("Line unrecognized: `PrivateKey{0}'", [PRIVATE]),
    # source: `wg show` with WG_HIDE_KEYS=never, `wg show <interface> preshared-keys`
    "wg-show-private": (journal("wg", "  private key: {0}"), [PRIVATE]),
    "wg-show-preshared": (journal("wg", "  preshared key: {0}"), [SHARED]),
    "wg-show-preshared-keys": (journal("wg", PEER + "        {0}"), [SHARED]),
    "xfrm-invalid-key": (journal("ip", 'Error: argument "0x{0}" is wrong: ALGO-KEYMAT value is invalid'), [HEX + "zz"]),
    "xfrm-long-key": (journal("ip", 'Error: argument "0x{0}" is wrong: ALGO-KEYMAT value makes buffer overflow'),
                      ["ab" * 600]),
    "xfrm-long-text-key": (journal("ip", 'Error: argument "{0}" is wrong: ALGO-KEYMAT value makes buffer overflow'),
                           ["k" * 600]),
    # source: `ip -o xfrm state` ends each part with a backslash instead of a new line
    "xfrm-state-oneline": (journal("ip", "src 192.0.2.1 dst 192.0.2.2\\        proto esp spi 0x00000100 reqid 0 mode "
                                         "transport\\        auth-trunc hmac(sha256) 0x{0} 96\\        enc cbc(aes) 0x{1}"
                                         "\\"), [HEX * 2, HEX]),
    "radius-name": (clients("localhost {0}"), ["SynthRadius5"]),
    "radius-fqdn": (clients("radius.example.net {0}"), ["SynthRadius5"]),
    "radius-any": (clients("* {0}"), ["SynthRadius5"]),
    "radius-name-blank": (clients("localhost {0}"), ["Synth Radius5"]),
    "radius-name-quote": (clients("localhost {0}"), ['Synth"Rad5']),
    "radius-address-quote": (clients("192.0.2.5 {0}"), ['Synth"Rad5']),
    "radius-secret-blank": (clients("secret {0}", 2), ["Synth Radius5"]),
    "radius-secret-colon": (clients("secret: {0}", 2), ["SynthRadius5"]),
    # `secret = Synth Radius5` without quotes
    "radius-comma": (journal("freeradius", "/etc/freeradius/3.0/clients.conf[2]: Syntax error: Expected comma after "
                                           "'{0}"), ["Synth': Radius5"]),
}


def sudo(command):
    return journal("sudo", "    root : PWD=/ ; USER=root ; COMMAND=" + command)


def radius(text):
    return journal("freeradius", text)


V3 = "-v3 -l authPriv -u mon -a SHA -A {0} -x AES -X {1} 192.0.2.1 sysName.0"
LOGIN = '(0) Login incorrect (pap: Cleartext password does not match "known good" password): '
WORDS = ["SynthWord1", "SynthWord2"]
# The command lines follow the usage text of snmp 5.9.4 and freeradius-utils 3.2.7 (Debian 13); systemd and sudo write
# them as they are. The messages of FreeRADIUS 3.2.7 were measured on 2026-12-24 with auth_badpass and auth_goodpass and
# with the debug output. The key file rows have the format of the file (chrony.keys, snmpd.conf).
SECRETS |= {
    "snmp-community": (process("/usr/bin/snmpget -v2c -c {0} 192.0.2.1 sysName.0"), WORDS[:1]),
    "snmp-community-attached": (sudo("/usr/bin/snmpwalk -v 2c -c{0} 192.0.2.1"), WORDS[:1]),
    "snmp-v3": (process("/usr/bin/snmpget " + V3), WORDS),
    "snmp-v3-tree": ("             \u2514\u25001465 snmpbulkwalk " + V3, WORDS),
    "snmp-v3-key": (sudo("/usr/bin/snmpget -v3 -u mon -3k {0} -3K {1} 192.0.2.1"), ["0x" + HEX, "0x" + HEX * 2]),
    "snmp-create-user": (sudo("/usr/bin/net-snmp-create-v3-user -ro -a SHA -A {0} -x AES -X {1} mon"), WORDS),
    "snmp-usm-passwd": (sudo("/usr/bin/snmpusm -v3 -u mon 192.0.2.1 passwd {0} {1} mon"), WORDS),
    "radtest": (sudo("/usr/bin/radtest -t pap bob {0} 192.0.2.1:1812 0 {1}"), WORDS),
    "radtest-tree": ("             \u251c\u25001465 radtest bob {0} 192.0.2.1 0 {1}", WORDS),
    "radtest-dash": (sudo("/usr/bin/radtest bob {0} 192.0.2.1 0 {1}"), ["-SynthWord1", "-SynthWord2"]),
    "radclient": (process("/usr/bin/radclient -r 1 -x 192.0.2.1:1812 status {0}"), WORDS[:1]),
    "radius-login": (radius(LOGIN + "[bob/{0}] (from client lab port 0)"), WORDS[:1]),
    "radius-login-ok": (radius("(1) Login OK: [bob/{0}] (from client lab port 0)"), ["Synth/Wo] rd1"]),
    "radius-login-host": (radius(LOGIN + "[host/pc1.example.net/{0}] (from client lab port 0)"), WORDS[:1]),
    "radius-debug-user": (radius('(0)   User-Password = "{0}"'), ["Synth Word1"]),
    "radius-debug-attempt": (radius('(0) pap: Login attempt with password "{0}" (10)'), WORDS[:1]),
    "radius-debug-known": (radius('(0) pap: Comparing with "known good" Cleartext-Password "{0}" (10)'), WORDS[:1]),
    "wg-shell": (process("/bin/sh -c echo {0} | wg set wg0 private-key /dev/stdin"), [PRIVATE]),
    "xfrm-abbreviated": (process("/usr/sbin/ip x s add src 192.0.2.1 dst 192.0.2.2 proto esp spi 1 enc aes {0}"),
                         ["sixteen-byte-key"]),
    "ntp-key": (journal("sh", "1 MD5 {0}"), WORDS[:1]),
    "ntp-key-hex": (journal("sh", "10 SHA256 HEX:{0}"), [HEX * 2]),
    "ntp-key-continuation": ("7 AES128 HEX:{0}", [HEX]),
    "snmp-com2sec": (journal("sh", "com2sec readonly default {0}"), WORDS[:1]),
    "snmp-user-file": (journal("sh", "createUser mon SHA {0} AES {1}"), WORDS),
}


def cron(command):
    return "Dec 23 06:05:01 host01 CRON[812]: (root) CMD (%s)" % command


# `Invalid user` and `Multiple logins` were measured with FreeRADIUS 3.2.7 on 2026-12-24 (auth_badpass, auth_goodpass);
# systemd and sudo drop the quotes of `sh -c '<command>'`; cron logs the command in parentheses, so the closing one can
# belong to the last value. `ntp-keygen -M` writes the key lines with a comment.
SECRETS |= {
    "radius-invalid-user": (radius("(0) Invalid user (Rejected: User-Name contains whitespace): [bob x/{0}] "
                                   "(from client lab port 0)"), ["Synth Wo] rd1"]),
    "radius-invalid-host": (radius("(3) Invalid user (Rejected: User-Name contains whitespace): [host/pc1 x/{0}] "
                                   "(from client lab port 0)"), WORDS[:1]),
    "radius-multiple": (radius("(1) Multiple logins (max 1) : [bob/{0}] (from client lab port 8)"), WORDS[:1]),
    "radtest-shell": (process("/bin/sh -c radtest bob {0} 192.0.2.1 0 {1}"), WORDS),
    "radtest-shell-tree": ("             \u251c\u25001465 /bin/sh -c radtest bob {0} 192.0.2.1 0 {1}", WORDS),
    "radclient-shell": (sudo("/bin/bash -c radclient -x 192.0.2.1:1812 status {0}"), WORDS[:1]),
    "snmp-shell": (process("/bin/sh -c snmpget -v2c -c {0} 192.0.2.1 sysName.0"), WORDS[:1]),
    "snmp-cron": (cron("snmpget -v2c -c {0} 192.0.2.1 sysName.0"), WORDS[:1]),
    "snmp-cron-v3": (cron("snmpget " + V3), WORDS),
    "radtest-cron": (cron("radtest bob {0} 192.0.2.1 0 {1}").removesuffix(")"), ["SynthWord1", "SynthWord2)"]),
    "radclient-cron": (cron("radclient -x 192.0.2.1:1812 status {0}").removesuffix(")"), ["SynthWord1)"]),
    "radtest-cron-shell": (cron("/bin/sh -c radtest bob {0} 192.0.2.1 0 {1} >/dev/null"), WORDS),
    "ntp-key-comment": (journal("sh", "1 MD5 {0}  # MD5 key"), WORDS[:1]),
    "ntp-key-comment-continuation": ("10 SHA1 {0} # SHA1 key", [HEX]),
}
# source: `Rejected in post-auth` (FreeRADIUS 3.2.7 src/main/auth.c, the function that writes `Login incorrect`). Cron
# logs the blanks before the command of a system crontab except the first one, and it keeps the quotes.
SECRETS |= {
    "radius-post-auth": (radius("(0) Rejected in post-auth: [bob/{0}] (from client lab port 0)"), WORDS[:1]),
    "radtest-cron-blanks": (cron("   radtest bob {0} 192.0.2.1 0 {1} >/dev/null"), WORDS),
    "radclient-cron-blanks": (cron("   radclient -x 192.0.2.1:1812 status {0} >/dev/null"), WORDS[:1]),
    "radtest-cron-quoted": (cron("/bin/sh -c 'radtest bob {0} 192.0.2.1 0 {1}'"), WORDS),
    "snmp-cron-quoted": (cron('/bin/bash -c "snmpget -v2c -c {0} 192.0.2.1 sysName.0"'), WORDS[:1]),
    # a line that ends inside the quotes was masked before and stays masked
    "mysql-cron-cut": (cron("/bin/sh -c '/usr/bin/mysql -p{0} shop").removesuffix(")"), WORDS[:1]),
}
# Derived rows from here to PLAIN, not measured: the shells, their groups of options, damaged and nested quotes, password
# variables and JSON arguments, put together in the cron, systemd and sudo lines above.
# The command of a shell after -c in a group of short options, in both quotes and without them (systemd and sudo).
SNMP = "snmpwalk -v2c -c {0} 192.0.2.1 sysName.0"
SECRETS |= {
    "%s-%s-%s" % (shell, options, name): (cron("%s -%s %s%s%s" % (shell, options, quote, SNMP, quote)), WORDS[:1])
    for shell in ("sh", "/bin/bash", "dash", "/bin/ash", "ksh", "/usr/bin/zsh")
    for options in ("c", "lc", "ec", "xc", "euxc", "cl")
    for name, quote in (("single", "'"), ("double", '"'))
}
SECRETS |= {
    "shell-group-radtest": (cron("bash -lc 'radtest bob {0} 192.0.2.1 0 {1}'"), WORDS),
    "shell-group-mysql": (cron('bash -lc "cd /srv && mysqldump -p{0} shop"'), WORDS[:1]),
    "shell-group-long-option": (cron("bash --norc -lc '" + SNMP + "'"), WORDS[:1]),
    "shell-group-more-options": (cron("bash -ec -x -- '" + SNMP + "'"), WORDS[:1]),
    "shell-group-option-name": (cron("bash -ceo pipefail '" + SNMP + " | tail -1'"), WORDS[:1]),
    "shell-option-name-after-c": (cron("bash -c -o pipefail '" + SNMP + " | tail -1'"), WORDS[:1]),
    "shell-group-name-after-c": (cron("bash -lc -eo pipefail '" + SNMP + " | tail -1'"), WORDS[:1]),
    "shell-group-nested": (cron("timeout 9 bash -lc 'sh -ec \"" + SNMP + "\"'"), WORDS[:1]),
    "shell-group-systemd": (process("/bin/bash -lc radtest bob {0} 192.0.2.1 0 {1}"), WORDS),
    "shell-group-sudo": (sudo("/bin/bash -euo pipefail -c radtest bob {0} 192.0.2.1 0 {1}"), WORDS),
    "shell-group-cut": (cron("bash -lc '" + SNMP).removesuffix(")"), WORDS[:1]),
    "shell-cut": (cron("bash -c '" + SNMP).removesuffix(")"), WORDS[:1]),
}
# The quotes hold only a part of the path of the command; the rows with -lc were masked before the groups were read.
SECRETS |= {
    "shell-quoted-path-systemd": (process('/bin/bash -lc "$DIR"/bin/mysqldump -p{0} shop'), WORDS[:1]),
    "shell-quoted-path-sudo": (sudo('/bin/bash -lc "$DIR"/' + SNMP), WORDS[:1]),
    "shell-quoted-path-c": (sudo('/bin/bash -c "$DIR"/bin/mysqldump -p{0} shop'), WORDS[:1]),
    "shell-quoted-path-cut": (cron("bash -c '\"$DIR\"/mysqldump -p{0} shop").removesuffix(")"), WORDS[:1]),
    "shell-quoted-path-radtest": (process('/bin/bash -lc "$DIR"/radtest bob {0} 192.0.2.1 0 {1}'), WORDS),
    "quoted-client-cron": (cron('cd /srv; "$DIR/mysqldump" -p{0} shop'), WORDS[:1]),
    "quoted-client-shell": (cron("bash -lc '\"$DIR/snmpwalk\" -v2c -c {0} 192.0.2.1'"), WORDS[:1]),
    "shell-quoted-redirect": (cron("bash -lc '" + SNMP + "'>/dev/null"), WORDS[:1]),
}
# A variable with a password right after the quote of the command or after the parenthesis of cron.
SECRETS |= {
    "variable-shell-single": (cron("bash -c 'PGPASSWORD={0} psql -h 192.0.2.1 shop'"), WORDS[:1]),
    "variable-shell-double": (cron('/bin/sh -c "MYSQL_PWD={0} mysqldump shop"'), WORDS[:1]),
    "variable-shell-group": (cron("bash -lc 'PGPASSWORD={0} psql shop | tail -1'"), WORDS[:1]),
    "variable-cron": (cron("PGPASSWORD={0} pg_dump shop"), WORDS[:1]),
}
# The value ends at the quote before the name at the latest: another secret behind it stays masked.
SECRETS |= {
    "variable-quoted-then-header": (cron('docker exec -e "PGPASSWORD={0}" db pg_dump shop | curl -T - '
                                         '-H "Authorization: Bearer {1}" https://192.0.2.1/'), WORDS),
    "variable-single-then-header": (cron("docker exec -e 'MYSQL_PWD={0}' db mysqldump shop | curl -T - "
                                         "-H 'Authorization: Basic {1}' https://192.0.2.1/"), WORDS),
    "variable-export-then-label": (cron('export "MYSQL_PWD={0}"; /srv/app/report -m "password: {1}"'), WORDS),
    "variable-inner-quotes": (cron("bash -lc 'PGPASSWORD=\"{0}\" psql shop' | curl -T - "
                                   "-H 'Authorization: Bearer {1}' https://192.0.2.1/"), ["Synth Word1", "SynthWord2"]),
    # the same quote again right after the name
    "variable-same-quote": (cron('docker exec -e "PGPASSWORD="{0}" db pg_dump shop | curl -H "Authorization: Bearer {1}"'),
                            WORDS),
    # a quote that never ends, right after the parenthesis of cron
    "variable-cron-open-quote": (cron('PGPASSWORD={0} pg_dump shop | curl -T - -H "Authorization: Bearer {1}" '
                                      'https://192.0.2.1/'), ['Synth"Word1', "SynthWord2"]),
}
# Escaped quotes inside the command, and an open quote in the password, which joins it with the text up to the next quote.
SECRETS |= {
    "shell-escaped-then-header": (cron("bash -lc 'mysqldump -p\\\"{0}\\\" shop | curl -T - -H \\\"Authorization: Bearer {1}\\\" "
                                       "https://192.0.2.1/'"), WORDS),
    "shell-escaped-passphrases": (cron("bash -lc 'snmpusm -v3 -u mon 192.0.2.1 passwd \\\"{0}\\\" {1} mon | "
                                       "curl -H \"Authorization: Bearer {2}\"'"), WORDS + ["SynthWord3"]),
    "shell-open-then-header": (cron("bash -lc \"mysqldump -p{0}'Authorization: Basic {1}' https://192.0.2.1/\""),
                               ["Synth'Word1 shop | curl -T - -H ", "SynthWord2"]),
    "shell-open-then-label": (cron("bash -lc 'mysqldump -p{0}\"password: {1}\"'"),
                              ['Synth"Word1 shop; /srv/app/report -m ', "SynthWord2"]),
}
# A service writes the command as JSON inside a text: the quotes are escaped and no blank follows a comma.
SECRETS |= {
    "variable-json-then-header": (journal("app", 'exec [\\"docker\\",\\"exec\\",\\"-e\\",\\"PGPASSWORD={0}\\",\\"db\\",'
                                                 '\\"report\\",\\"-H\\",\\"Authorization: Bearer {1}\\"]'), WORDS),
    "variable-json-empty": (journal("app", 'exec [\\"-e\\",\\"PGPASSWORD=\\",\\"-H\\",\\"Authorization: Bearer {0}\\"]'),
                            WORDS[:1]),
    # the rule for labels takes the backslash of the closing quote too
    "variable-json-label": (journal("app", 'exec [\\"-e\\",\\"MYSQL_PWD={0}\\",\\"-m\\",\\"password: {1}"]'), ["SynthWord1", "SynthWord2\\"]),
    "option-json-blank": (journal("app", 'exec [\\"mysqldump\\",\\"--password={0}\\",\\"shop\\"]'), ["Synth Word1"]),
}
# Passwords with blanks that end with the word of a label, and one that ends with the name of a command.
SECRETS |= {
    "snmpusm-label-words": (cron('snmpusm -v3 -u mon 192.0.2.1 passwd "{0}" "{1}" mon'),
                            ["old lab passphrase", "new lab passphrase"]),
    "sshpass-label-word": (cron("sshpass -p '{0}' ssh 192.0.2.1"), ["lab secret"]),
    "mysql-command-word": (cron("mysqldump -p'{0}' shop"), ["Synth/ip"]),
    "shell-snmpusm-label-words": (cron("bash -lc 'snmpusm -v3 -u mon 192.0.2.1 passwd \"{0}\" \"{1}\" mon'"),
                                  ["old lab passphrase", "new lab passphrase"]),
    "shell-sshpass-label-word": (cron("bash -lc \"sshpass -p '{0}' ssh 192.0.2.1\""), ["lab secret"]),
    "shell-mysql-path-word": (cron("bash -lc 'mysqldump -p{0} shop'"), ["Synth/ip"]),
    "shell-mysql-command-word": (cron("bash -lc \"mysqldump -p'{0}' shop\""), ["Synth/ip"]),
    "shell-separator-in-value": (cron("bash -lc 'snmpget -v3 -u mon -A \"{0}\" -x AES -X \"{1}\" 192.0.2.1'"),
                                 ["Synth | Word1;", "Synth Word2"]),
}
# The way to write a quote inside the quotes of a shell, and a whole argument in quotes.
SECRETS |= {
    "shell-quote-in-quotes": (cron("bash -lc 'mysqldump -p'\\''{0}'\\'' shop'"), ["Synth Word1"]),
    "shell-same-quote": (cron("bash -lc 'mysqldump -p'{0}' shop' >/dev/null"), WORDS[:1]),
    "shell-same-quote-path": (cron('bash -lc ""$DIR"/bin/snmpget -v3 -u mon -A "{0}" -X {1} 192.0.2.1" | tail -1'), WORDS),
    "shell-same-quote-end": (cron("bash -lc 'mysqldump shop -p{0} >/dev/null"), ["'SynthWord1"]),
    "shell-same-quote-marker": (cron("bash -lc 'env MYSQL_PWD='{0}' mysqldump -p'{1}' shop'"), WORDS),
    "shell-same-quote-variable": (cron("bash -lc 'MYSQL_PWD='{0}' mysqldump -p{1} shop | curl -H 'X-Id: 7' 192.0.2.1'"), WORDS),
    "shell-quoted-path-open": (cron('bash -lc ""$DIR/mysqldump" -p{0} shop').removesuffix(")"), WORDS[:1]),
    "shell-group-sudo-name": (journal("sudo", "root : COMMAND=bash -lc '" + SNMP + "'"), WORDS[:1]),
    "shell-quoted-option": (cron("bash -lc 'mysqldump \"-p{0}\" shop'"), ["Synth Word1"]),
    "variable-argument-blank": (cron('docker exec -e "PGPASSWORD={0}" db pg_dump shop'), ["Synth Word1"]),
}
PLAIN = [
    journal("ntpd", "3 md5 errors"),
    radius("(0) Invalid user (Rejected: User-Name contains whitespace): [bob x] (from client lab port 0)"),
    radius("(0) Invalid user: [bob] (from client lab port 0)"),
    radius("(1) Multiple logins (max 1) : [bob] (from client lab port 8)"),
    radius("(0) Rejected in post-auth: [bob] (from client lab port 0)"),
    radius("(0) Rejected in post-auth: [host/pc1.example.net] (from client lab port 0)"),
    cron("   cd / && run-parts --report /etc/cron.hourly"),
    cron("/bin/sh -c 'echo the radtest of bob is fine'"),
    cron("bash -lc 'echo the radtest of bob is fine'"),
    cron("bash -lc 'cd /srv/app && ./backup.sh -c daily.conf --keep 7' >/dev/null 2>&1"),
    cron('/bin/bash --norc /usr/local/bin/report -c "daily report" --rcfile \'the list\''),
    cron("bash --norc 'my script.sh' -v"),
    cron("bash -lc 'PGPASSFILE=/etc/shop/pgpass psql -h 192.0.2.1 shop'"),
    process("/bin/bash -lc exec /usr/bin/app -c /etc/app.conf --port 8080"),
    cron("bash -lc 'find /srv -name \"mysql\" -print'"),
    cron('find "/srv/my dir" -name "mysql" -print'),
    journal("app", "it's the bash -c option that isn't read"),
    cron("/usr/lib/sysstat/debian-sa1 1 1"),
    cron("radclient -S /etc/secret-file 192.0.2.1:1812 status"),
    process("/bin/sh -c echo the radtest of bob is fine"),
    journal("chronyd", "Selected source 192.0.2.1 (ntp.example.net)"),
    journal("snmpd", "com2sec line 3 has no community in the file"),
    process("/usr/sbin/snmpd -LOw -c /etc/snmp/snmpd.conf -f -p /run/snmpd.pid"),
    process("/usr/bin/snmpget -v3 -l noAuthNoPriv -u mon -a SHA -x AES -t 5 192.0.2.1 sysName.0"),
    process("/usr/bin/radclient -S /etc/secret-file -c 3 192.0.2.1:1812 status"),
    radius(LOGIN + "[bob] (from client lab port 0)"),
    radius(LOGIN + "[host/pc1.example.net] (from client lab port 0)"),
    radius("(3) Login incorrect (chap: Password comparison failed: password is incorrect): "
           "[bob/<via Auth-Type = CHAP>] (from client lab port 0)"),
    "     Loaded: loaded (/etc/systemd/system/x.service; enabled) radtest of the server room is fine",
    radius("(0)   NAS-IP-Address = 192.0.2.5"),
    journal("ip", "src 192.0.2.1 dst 192.0.2.2"),
    journal("ip", "        proto esp spi 0x00000103 reqid 0 mode transport"),
    journal("ip", "        anti-replay context: seq 0x0, oseq 0x0, bitmap 0x00000000"),
    process("/usr/sbin/ip xfrm state"),
    journal("wg-quick", "[#] ip link set mtu 1420 up dev wgz"),
    journal("wg", "PublicKey = " + PEER),
    journal("wg", "AllowedIPs = 192.0.2.10/32"),
    journal("wg", "Endpoint = 192.0.2.77:51820"),
    journal("wg", "  public key: " + PUBLIC),
    journal("wg", "peer: " + PEER),
    journal("wg-quick", "Line unrecognized: `AlowedIPs=192.0.2.10/32'"),
    journal("chronyd", "Could not decode key 2"),
    journal("chronyd", "Could not parse key at line 5 in file /etc/chrony/chrony.keys"),
    journal("ntpd", "AUTH: authreadkeys: unknown auth type 3, NIC"),
    journal("snmpd", "/etc/snmp/snmpd.conf: line 3: Error: cannot resolve IPv4 source hostname"),
    journal("freeradius", "/etc/freeradius/3.0/clients.conf[1]: Expecting section start brace '{' after \"client lab\""),
    clients("ipaddr 192.0.2.1", 2).replace("{{", "{"),
    clients("shortname lab1", 2).replace("{{", "{"),
    clients("server lab").replace("clients.conf", "sites-enabled/default").replace("{{", "{"),
    journal("ip", "Error: argument \"transport\" is wrong: unknown"),
]


def read(monkeypatch, query, text, mode=disclosure.STANDARD):
    outputs = {"uname -a": "Linux host01 6.12.0-test #1 SMP x86_64 GNU/Linux\n", QUERIES[query]: text}
    monkeypatch.setattr(engine, "_exec_read", lambda _auth, _platform, command, **_: (0, outputs[command]))
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    auth = replace(_target("linux", query), read_inventory={"services": (SERVICE,)})
    with disclosure.use(disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": mode})):
        page = read_visibility.ssh_read(auth, "wire-test", "linux", query, {"service": SERVICE}, 0, 48_000, None)
    assert page["ok"] and page["next_offset"] is None, page
    return page["untrusted_device_output"]


@pytest.mark.parametrize("query", QUERIES)
@pytest.mark.parametrize("name", SECRETS)
def test_only_the_key_is_masked(monkeypatch, query, name):
    row, secrets = SECRETS[name]
    around = "%s\n" + "\n".join(PLAIN) + "\n"
    assert read(monkeypatch, query, around % row.format(*secrets)) == (
        around % row.format(*["<REDACTED>"] * len(secrets)))


@pytest.mark.parametrize("query", QUERIES)
@pytest.mark.parametrize("name", SECRETS)
def test_strict_view_is_the_view_of_the_masked_text(monkeypatch, query, name):
    row, secrets = SECRETS[name]
    masked = row.format(*["<REDACTED>"] * len(secrets)) + "\n"
    shown = read(monkeypatch, query, row.format(*secrets) + "\n", disclosure.STRICT)
    assert not [secret for secret in secrets if secret in shown]
    assert shown == project("linux", READ_QUERIES["linux"][query].visibility, masked).text


@pytest.mark.parametrize("query", QUERIES)
def test_network_facts_and_key_file_errors_stay(monkeypatch, query):
    text = "\n".join(PLAIN) + "\n"
    assert read(monkeypatch, query, text) == text


@pytest.mark.parametrize("query", QUERIES)
@pytest.mark.parametrize("end", ["", " port 40022"])
def test_the_sshd_message_stays_readable(monkeypatch, query, end):
    # The standard view shows the login name of sshd messages as a pseudonym; the rest is unchanged.
    row = journal("sshd", "Invalid user %s from 192.0.2.1" + end) + "\n"
    shown = read(monkeypatch, query, row % "bob")
    assert re.fullmatch(re.escape(row).replace("%s", r"user\#[0-9a-f]{8}"), shown), shown


# --- the additional pass alone ----------------------------------------------------------------------------------

MARK = "<REDACTED>"
PARTS = ["bash", "/bin/sh", "zsh", "-c", "-lc", "-ceo pipefail", "-o", "--", "CMD (", "COMMAND=", "PGPASSWORD=", "MYSQL_PWD=",
         "--password=", "--password", "-e", "mysqldump", "/usr/bin/mysql", "$DIR/snmpget", "radtest", "snmpusm", "passwd",
         "sshpass", "curl", "-u", "bob:", "-p", "-A", "ip xfrm state add enc aes", "Authorization: Bearer", "SynthWord1", "0x12",
         MARK, "<", ">", "REDACTED", '"', "'", '\\"', "\\'", "'\\''", "\\", "\\\\", " ", " ", " ", "  ", "\t", ";", "|", "&", "(", ")", ",",
         "[", "\u00a0", "\n"]


def only_masks(before, after):
    """`after` is `before` with some parts replaced by the marker: the rest is there unchanged and in the same order."""
    first, *rest = after.split(MARK)
    if not rest:
        return before == after
    if not before.startswith(first) or before.count(MARK) > after.count(MARK):
        return False
    at = len(first)
    for part in rest[:-1]:
        if (found := before.find(part, at)) < 0:
            return False
        at = found + len(part)
    return len(before) - len(rest[-1]) >= at and before.endswith(rest[-1])


def test_the_additional_pass_only_masks_more_text():
    mask = plugin_host.lx_layer("disclosure.sanitize_linux").mask_shell_commands
    source = random.Random(1028)
    texts = [row.format(*secrets) for row, secrets in SECRETS.values()]
    texts += [row.format(*[MARK] * len(secrets)) for row, secrets in SECRETS.values()]
    texts += ["".join(source.choices(PARTS, k=source.randint(1, 30))) for _ in range(3000)]
    changed = 0
    for text in texts:
        after = mask(text)
        assert only_masks(text, after), (text, after)
        changed += after != text
    assert changed > 300
    assert not only_masks("a b", "a " + MARK + "c") and not only_masks(MARK + " b", "b")


def test_the_additional_pass_leaves_masked_and_plain_lines():
    mask = plugin_host.lx_layer("disclosure.sanitize_linux").mask_shell_commands
    for text in (*PLAIN, *(row.format(*[MARK] * len(secrets)) for row, secrets in SECRETS.values())):
        assert mask(text) == text


# --- the time and the unchanged result of the rules that read a long line ------------------------------------------

LINEAR = plugin_host.lx_layer("disclosure.sanitize_linux")
QUOTED = r"""(?:"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*')"""
WG_KEY = "[A-Za-z0-9+/]{43}="
# The expressions that the linear rules replace: the same words and values, in a time that grows with the square of a line.
OLD_WORD = re.compile(r"(?:" + QUOTED + r"|\S)+")
OLD_OPTION = re.compile(r"(?i)(?<![^\s=])(?:--password=|(?:PGPASSWORD|MYSQL_PWD)=)(?P<value>(?:" + QUOTED + r"|\S)+)")
OLD_KEYS = tuple(map(re.compile, (
    r"Error: argument \"(?:0x)?(?P<value>[^\n]+)\" is wrong: ALGO-KEYMAT",
    r"Key is not the correct length or format: `(?P<value>[^\n]+)'",
    r"Line unrecognized: `[^\n]*?(?P<value>" + WG_KEY + ")",
    r"(?i)Line unrecognized: `[^\n]*?key[\"']?[:=]*(?P<value>[^\n]+)'",
    r"(?:Login (?:OK|incorrect)|Invalid user|Multiple logins|Rejected in post-auth)\b[^\n]*?: "
    r"\[(?:host/[^/\n]+|(?!host/)[^/\n]+)/"
    r"(?!<(?:via Auth-Type = |CHAP-Password>|no User-Password attribute>))(?P<value>[^\n]+)\] \(from client ",
)))
NEW_KEYS = (*LINEAR.LOG_LINUX_KEYS[2:3], *LINEAR.LOG_LINUX_KEYS[5:8], LINEAR.LOG_LINUX_KEYS[15])
ARGV_PARTS = ['"', "'", '\\"', "\\'", "\\", "\\\\", "a", ";", " ", " ", "\t", "\r", "\n", "\u00a0", "\u2028", "\x1c", "\u010d",
              "--password=", "PGPASSWORD=", "mysql_pwd=", "="]
KEY_PARTS = ["Login incorrect", "Login OK", "Login OKx", "Invalid user", ": [", ": [bob/", "host/", "host", "/", "] (from client ",
             "<CHAP-Password>", "<via Auth-Type = ", 'Error: argument "', "0x", '" is wrong: ALGO-KEYMAT', "Line unrecognized: `",
             "Key is not the correct length or format: `", "key", "\u212aEY", "=", ":", "'", '"', "a", " ", "\r", "\n", "A" * 43 + "=", "A" * 43]


def random_texts(parts, count=6000):
    source = random.Random(1028)
    return ["".join(source.choices(parts, k=source.randint(1, 40))) for _ in range(count)]


def test_the_words_of_a_command_line_are_the_same_as_before():
    for text in random_texts(ARGV_PARTS):
        assert list(LINEAR._argv_words(text)) == [(match.start(), match[0]) for match in OLD_WORD.finditer(text)], ascii(text)


def test_the_password_options_are_the_same_as_before():
    found = 0
    for text in random_texts(ARGV_PARTS):
        before = [LINEAR._log_value_edit(match) for match in OLD_OPTION.finditer(text)]
        assert LINEAR._linux_option_edits(text) == before, ascii(text)
        found += len(before)
    assert found > 1000


def test_the_values_of_the_key_messages_are_the_same_as_before():
    found = dict.fromkeys(range(len(OLD_KEYS)), 0)
    for number, (old, new) in enumerate(zip(OLD_KEYS, NEW_KEYS, strict=True)):
        # the parts of the other messages leave too few whole ones: each message comes with its own parts more often
        words = [part for part in KEY_PARTS if part.strip() and part in old.pattern.replace("\\", "")]
        for text in random_texts(KEY_PARTS + 4 * words + [": [bob/", "] (from client ", "'"]):
            before = [match.span("value") for match in old.finditer(text)]
            assert [match.span("value") for match in new.finditer(text)] == before, (number, ascii(text))
            found[number] += len(before)
    assert min(found.values()) > 100, found


def test_a_variable_inside_the_value_of_another_one_ends_at_its_own_blank():
    # the value of the first variable ends behind the second one
    line = cron('PGPASSWORD="SynthWord1 (MYSQL_PWD=SynthWord2 pg_dump shop" tail').replace("CMD (", "CMD ((")
    variables = list(LINEAR._shell_variables(line, LINEAR._shell_quotes(line)))
    assert [line[start:end] for start, end in variables] == ['"SynthWord1 (MYSQL_PWD=SynthWord2 pg_dump shop"', "SynthWord2"]


# One unit repeated up to the length. The rules before took 5 s and more for each of these lines, now all take a part of 1 s.
LONG = {
    "escaped-double": ('\\"', 48_000), "escaped-single": ("\\'", 48_000), "escaped-words": ('x\\" y ', 24_000),
    "option-value": ("--password=" + '\\"' * 12_000, 24_000), "variable-value": ("PGPASSWORD=" + "\\'" * 12_000, 24_000),
    "variable-parenthesis": ("(PGPASSWORD=", 192_000), "variable-parenthesis-mysql": ("(MYSQL_PWD=", 192_000),
    "option-parenthesis": ("(--password=", 192_000), "xfrm-message": ('Error: argument "0x', 120_000),
    "wg-key-message": ("Key is not the correct length or format: `", 240_000), "wg-line-message": ("Line unrecognized: `", 96_000),
    "radius-login": ("Login incorrect: [a/", 12_000), "radius-user": ("Invalid user ", 120_000),
}


@pytest.mark.parametrize("name", LONG)
def test_a_long_line_takes_no_square_time(name):
    unit, size = LONG[name]
    line = (unit * (size // len(unit) + 1))[:size]
    start = time.process_time()
    redact_device_log(line, platform="linux")
    assert time.process_time() - start < 2.5
