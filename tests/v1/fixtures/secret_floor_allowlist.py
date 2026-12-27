"""Public text that historical redaction could consume while looking for credentials."""
import re

from netops_core.plugins.ju.disclosure.kmask import junos_snmp_communities
from netops_core.secret_classes import secret_at, token_at

_ENC_WORD = re.compile(r'\bENC(?P<gap>(?:[ \t]|\\[nrt])+)(?P<value>[^\s"\']+)')
_ENC_ADDRESS = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?")
_ENC_PUBLIC_FIELD = re.compile(r"""(?i)\b(?:comments?|description|alias|title|text)[ \t]+["']?$""")
_COMMUNITY_PREFIX = re.compile(
    r"(?i)(?:^[ \t]*set[ \t]+|(?:(?<![\w-])(?:snmp|snmp-server|trap[ -]server|bad)[^\S\r\n]+)|"
    r"^[ \t]*(?:(?:snmp-server|snmp)[ \t]+host|snmp-agent)\b[^\r\n]*[ \t]+)"
    r"community[ \t]*[:=]?[ \t]+$"
)
_EMBEDDED_LABEL = re.compile(
    r"(?i)(?:(?:\bNOPASSWD|\b[\w-]*(?:adminpassword|fortitoken|xaccess[ \t]+token))[ \t]*[:=][ \t]*"
    r"|\S--(?:password|passwd|secret|token|api-key|api-token|access-token)(?:=|[ \t]+)"
    r"|\\[nrt](?:password|passwd|secret)\\[nrt][ \t]*"
    r"""|\wENC(?:[ \t]|\\[nrt])+|(?<=[^\W_])(?:passphrase|password|passwd|secret)[ \t]*[:=][ \t]*["']?"""
    r"""|(?<=[^\s#>])(?:(?<!un)set|unset|encrypted)\s+(?:password|passwd)\s+(?:ENC(?:\s|\\[nr])+)?["']?"""
    r"""|(?<=[\w'\"])(?:secret|password|passwd)[ \t]+(?:\d+|sha512|sha256|sha1|scrypt|pbkdf2|md5)[ \t]+"""
    r"""|\b(?:password|passwd|secret)["'])$"""
)
_BARE_COMMUNITY_LABEL = re.compile(r"""(?i)\bcommunity[ \t]+(?:password|passwd)[ \t]*(?:["'])?$""")
_BARE_ACCOUNT_LABEL = re.compile(r"(?i)\S[ \t]+(?:secret|password|passwd)[ \t]+"
                                r"(?:level[ \t]+\d+[ \t]+)?"
                                r"(?:(?:\d+|sha512|sha256|sha1|scrypt|pbkdf2|md5)[ \t]+)?$")
_CLI_ACCOUNT = re.compile(r"(?i)(?:^|[\s#>])(?:username|enable|set|encrypted)\b")
_LINE_END = r"(?:\r\n|\r(?!\n)|(?<!\r)\n)"
_DETACHED_ENCRYPTED_LABEL = re.compile(rf"(?i)\bencrypted[ \t]*{_LINE_END}[ \t]*{_LINE_END}"
                                      r"\s*(?:password|passwd)\s+$")
_OPTION_ARGUMENT_LABEL = re.compile(
    r"""(?i)(?:^|[\s'"=])--(?:password|passwd|secret)[ \t]+(?:password|passwd|secret)[ \t]+[:=][ \t]*$"""
)
_GLUED_HASH_LABEL = re.compile(
    r"(?i)\$(?:1|5|6|apr1)\$[^$\s]+\$[\w./-]+"
    r"(?:(?:set|encrypted)[ \t]+(?:password|passwd)[ \t]*[\r\n]+[ \t]*(?:password|passwd)[ \t]+"
    r"|(?:password|passwd)[ \t]*:[ \t]*(?:password|passwd)[ \t]+(?:password|passwd)[ \t]+)$"
)


def floor_exemption(text, position):
    """The specific source syntax that may be returned even if an old rule masked it."""
    start, stop = token_at(text, position)
    begin = max(text.rfind("\n", 0, start), text.rfind("\r", 0, start)) + 1
    end = re.search(r"[\r\n]", text[start:])
    line = text[begin:start + end.start()] if end else text[begin:]
    prefix = text[begin:start]
    for match in _ENC_WORD.finditer(line):
        low, high = match.span("value")
        if low <= position - begin < high and not re.search(
            r"(?i)(?:secret|pass(?:word|wd|phrase)|key|psk\w*|token)[ \t:=]*$", line[:match.start()]
        ):
            token = match["value"]
            if (_ENC_PUBLIC_FIELD.search(line[:match.start()]) or re.search(r"\\[nr]", match["gap"])
                    or _ENC_ADDRESS.fullmatch(token) or (
                line[high:].strip() and not re.fullmatch(r"[A-Za-z0-9+/]{12,}={0,2}", token)
            )):
                return "enc-as-word"
    if (re.search(r"(?i)\bcommunity[ \t]*(?:[:=][ \t]*)?$", prefix) or _BARE_COMMUNITY_LABEL.search(prefix)
            ) and not _COMMUNITY_PREFIX.search(prefix):
        if not any(low <= position < high for low, high in junos_snmp_communities(text)):
            return "bare-community"
    before = text[max(0, start - 200):start]
    if _EMBEDDED_LABEL.search(before) or _GLUED_HASH_LABEL.search(before):
        return "label-within-word"
    if _OPTION_ARGUMENT_LABEL.search(prefix):
        return "label-within-option-value"
    if (_BARE_ACCOUNT_LABEL.search(prefix) and not _CLI_ACCOUNT.search(prefix) and not text[start:stop].startswith("$")
            or _DETACHED_ENCRYPTED_LABEL.search(before)):
        return "bare-account-label"
    return None


def required_secret_at(text, position):
    return secret_at(text, position) and floor_exemption(text, position) is None
