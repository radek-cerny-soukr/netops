"""Cisco IOS/IOS XE and NX-OS syntax of credentials in logged commands and audit log lines (moved from sanitize)."""

from __future__ import annotations

import re

from netops_core.disclosure.sanitize_rules import _LOG_CLI_VALUE, _LOG_COMMAND_END, _LOG_VALUE


_IOS_COMMAND_START = re.compile(r"(?i)^User:\S+[ \t]+logged command:[ \t]*")
_LOG_NXOS_AUDIT = re.compile(r"(?im)%(?:PARSER|VSHD|VSHD_MGR)-[0-7]-[A-Z\d_]+:[ \t]*(?P<body>[^\r\n]*)")
# "auth: <method>" names an AAA method (local, radius, tacacs+, none, pap, chap) and stays visible;
# any other "auth:" value is a credential.
_LOG_NXOS_AUTH_METHOD = r"(?:local|radius|tacacs\+?|none|pap|chap)(?=[\s,;)\]]|[.!?](?:[ \t]|$)|$)"
_LOG_NXOS_CREDENTIAL = re.compile(
    rf"(?i)(?<![\w-])(?:auth[ \t]*:[ \t]*(?!{_LOG_NXOS_AUTH_METHOD})|priv[ \t]*:[ \t]*)"
    rf"(?P<value>{_LOG_VALUE})"
    rf"|(?<![\w-])key[ \t]*=[ \t]*(?P<key>{_LOG_VALUE})"
)


def bind(*, _SECRET_TYPE):
    """Compile the command rule with the role's shared account type syntax."""
    global _LOG_COMMAND_TRAILING_CREDENTIAL
    _LOG_COMMAND_TRAILING_CREDENTIAL = re.compile(
        rf"(?i)^[ \t]*(?:username[ \t]+\S+(?:[ \t]+(?:privilege|role|algorithm-type)[ \t]+\S+)*[ \t]+(?:password|secret)"
        rf"|enable[ \t]+(?:algorithm-type[ \t]+\S+[ \t]+)?(?:password|secret)(?:[ \t]+level[ \t]+\d+)?"
        rf"|(?:set[ \t]+)?(?:password|passwd|secret))(?:[ \t]+(?:{_SECRET_TYPE}))?"
        rf"[ \t]+(?P<value>{_LOG_COMMAND_END})"
    )


_LOG_CISCO_KEY_TYPE = r"(?:[ \t]+[07](?=[ \t]+\S))?"
# RADIUS/TACACS+ "key" is the last argument of a server host command, after
# options such as alias, idle-time, backoff exponential, key-wrap or nat.
_LOG_CISCO_TRAILING_KEY = re.compile(
    rf"(?i)^[ \t]*(?:(?:radius|tacacs)-server(?:[ \t]+host[ \t]+\S+[^\r\n]*?)?[ \t]+key"
    rf"|radius[ \t]+server[ \t]+\S+[ \t]+key|neighbor[ \t]+\S+[ \t]+password"
    rf"|area[ \t]+\S+[ \t]+virtual-link[ \t]+\S+[^\r\n]*?[ \t]+"
    rf"(?:authentication-key|message-digest-key[ \t]+\d+[ \t]+md5))"
    rf"{_LOG_CISCO_KEY_TYPE}[ \t]+(?P<value>{_LOG_COMMAND_END})"
)
# key-wrap encryption-key <key> message-auth-code-key <key> [format {ascii|hex}]
_LOG_CISCO_KEY_WRAP = re.compile(
    rf"(?i)(?<!\S)key-wrap[ \t]+encryption-key{_LOG_CISCO_KEY_TYPE}[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)
_LOG_CISCO_KEY_WRAP_MAC = re.compile(
    rf"(?i)(?<!\S)key-wrap[ \t]+[^\r\n]*?(?<!\S)message-auth-code-key{_LOG_CISCO_KEY_TYPE}"
    rf"[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)
_LOG_COMMAND_CREDENTIAL = re.compile(
    rf"(?i)^[ \t]*(?:snmp-server[ \t]+community|community"
    rf"|snmp-server[ \t]+host[ \t]+\S+(?:[ \t]+vrf[ \t]+\S+)?(?:[ \t]+(?:traps|informs))?"
    rf"(?:[ \t]+version[ \t]+(?:1|2c))?"
    rf"(?![ \t]+(?:vrf|traps|informs|version|use-vrf|source-interface|filter-vrf)(?=[ \t]|$))"
    rf"|(?:standby|vrrp)\b[^\r\n]*?[ \t]+authentication"
    rf"(?:[ \t]+(?:text|md5[ \t]+key-string)(?:[ \t]+\d+)?|(?![ \t]+(?:text|md5|key-chain)\b))"
    rf"|radius[ \t]+server[ \t]+host[ \t]+\S+(?:[ \t]+used-by[ \t]+\S+)?[ \t]+key"
    rf"|ip[ \t]+ospf[ \t]+(?:authentication-key|message-digest-key[ \t]+\d+[ \t]+md5){_LOG_CISCO_KEY_TYPE}"
    rf"|crypto[ \t]+isakmp[ \t]+key(?:[ \t]+[06](?=[ \t]+{_LOG_CLI_VALUE}[ \t]+(?:address|hostname|ipv6)\b))?"
    rf"|key-string(?:[ \t]+[0-9](?=[ \t]+\S))?"
    rf"|key(?:[ \t]+[0-9](?=[ \t]+\S)|(?![ \t]+(?:chain\b|\d+[ \t]*$)))"
    rf")[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)
_LOG_CISCO_SNMP_USER_START = re.compile(rf"(?i)^[ \t]*snmp-server[ \t]+user[ \t]+{_LOG_CLI_VALUE}")
_LOG_CISCO_SNMP_USER = re.compile(
    rf"(?i)(?<!\S)(?:auth[ \t]+(?:md5|sha-2[ \t]+(?:256|384|512)|sha(?:-?\d+)?)"
    rf"|priv(?:acy)?(?:[ \t]+(?:aes(?:-?\d+|[ \t]+(?:128|192|256))?|des|3des))?)"
    rf"[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)
