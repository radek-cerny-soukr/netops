"""The generic credential rules of the Helper text redaction (Core home, 1.0.24; the logic is that of H/sanitize of 1.0.23).

Pure functions and patterns without state: the secret labels and their quoted/bare values, the HTTP credentials in free
text, the SNMP CLI lines, the common patterns of device logs, private key blocks, terminal controls and the known-secret
masking. The rules that read the grammar of one vendor stay with the role or the plugin of the vendor.
"""
from __future__ import annotations

import bisect
import json
import re
from typing import Iterable

from .classes import WEBHOOK_PATH_FORMS, WEBHOOK_PATH_SECRETS
from .redaction import FORMAT_CONTROL, PVE_TOKEN, _URL_TOKEN_PREFIX, _URL_TOKEN_VALUE
from . import spans as _spans
from .spans import Marked
from .tracked_spans import edits, sub


# `community` is a label of a secret only for SNMP (secret classes, docs/security/secret-classes.md): `snmp community`,
# `snmp_community`, Ruckus `RO Community=`/`RW Community=`. A BGP community or route target (`Community: 65000:100`,
# `Extcommunity: RT:2:20`) is a routing fact and stays.
_SECRET_LABELS = (
    r"(?:api|access)[_ -]?token|bearer|token|api[_ -]?key|password|passwd|secret|snmp[_ -]?community|r[ow][_ -]?community"
)
# Escape-aware quoted values; an unclosed quote redacts to the end of the line.
_DOUBLE_QUOTED = r'"(?:\\[^\r\n]|[^"\\\r\n])*(?:"|[^\r\n]*)'
_SINGLE_QUOTED = r"'(?:\\[^\r\n]|[^'\\\r\n])*(?:'|[^\r\n]*)"
ASSIGNED_QUOTED_SECRET = re.compile(
    rf"""(?ix)
    (?P<prefix>(?<![\w-])["']?(?:{_SECRET_LABELS})["']?\s*[:=]\s*)
    (?:{_DOUBLE_QUOTED}|{_SINGLE_QUOTED})
    """
)
ASSIGNED_BARE_SECRET = re.compile(
    rf"""(?ix)
    (?P<prefix>(?P<url_token>{_URL_TOKEN_PREFIX})|(?<![\w-])["']?(?:{_SECRET_LABELS})["']?\s*[:=]\s*)
    (?(url_token){_URL_TOKEN_VALUE}|[^\s,}}\]\r\n]+)
    """
)
# A bearer token (RFC 6750 b64token) runs to a blank, but not over the end of its value (1.0.24): a double quote (also
# an escaped one) that closes a JSON string or a log field (closing brackets and separators may follow it, then a
# blank, the end, the next quote or JSON value), or an escaped line break or tab of a raw JSON text. A quote that a
# separator and more of the token follow (`x",y`) ends nothing.
# After a comma require a complete JSON number or lowercase literal and its delimiter.
_BEARER_END = (
    r'''\\?"(?:[,;)\]}]*(?:[\s"\\\[{]|\Z)'''
    r'|[\]}]*,(?-i:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)[ \t\r\n]*[,\]}])'
    r'|\\[nrt]'
)
BEARER_SECRET = re.compile(rf"(?i)(\bbearer[ \t]+)(?:(?!{_BEARER_END})\S)+")
SECRET_LABEL = re.compile(_SECRET_LABELS, re.I)
LABEL_CHUNK = 262144
LABEL_OVERLAP = 64
SNMP_CLI_SECRET = re.compile(
    r"(?im)^([^\S\n]*(?:snmp-server\s+community|set\s+community)\s+)(?:" + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED + r"|\S+)"
)
# An unquoted `set community` value that is a BGP community list (IOS and VOSS route-map `set community 65000:100
# no-export`, `additive`, well-known communities) is a routing fact, not an SNMP credential. FortiOS and FortiADC quote
# the SNMP community of their tables (`set community "public"`); every other value stays masked.
_BGP_COMMUNITY_WORD = (r"(?:\d{1,10}(?::\d{1,10}){0,2}|(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}|no-export(?:-subconfed)?|"
                       r"no-advertise|no-peer|local-as|internet|none|additive|gshut|graceful-shutdown|blackhole|"
                       r"accept-own(?:-nexthop)?|llgr-stale|no-llgr|delete)")
BGP_COMMUNITY_LIST = re.compile(r"(?i)" + _BGP_COMMUNITY_WORD + r"(?:[ \t]+" + _BGP_COMMUNITY_WORD + r")*[ \t]*\r?")


def _bgp_set_community(value, *, snmp_context=False) -> bool:
    """Recognize unquoted route-map community lists outside an SNMP block."""
    return not snmp_context and BGP_COMMUNITY_LIST.fullmatch(value) is not None


def _replace_snmp_cli(match):
    if "snmp-server" not in match.group(1).lower():
        text, start = match.string, match.end(1)
        end = text.find("\n", start)
        if _bgp_set_community(text[start:] if end < 0 else text[start:end]):
            return match.group(0)
    return _replace_credential(match)


# The lines of a CLI configuration that carry an SNMP community: `set community <value>` (any CLI; a route-map BGP
# community list stays) and the `config`, `end` and `set name` lines that a vendor section context reads.
_SNMP_PREFIX = r'[ \t]*(?:\x1b\[[0-?]*[ -/]*[@-~][ \t]*)*'
_SNMP_LINE = re.compile(r'(?im)^(' + _SNMP_PREFIX +
                        r')(config[ \t]+[^\r\n]+|end[ \t]*|set[ \t]+(?:community|name)[ \t]+)')


def snmp_line_spans(value, sections=None):
    """The spans of the SNMP community values of the `set community` lines of ``value``, in line order with the spans
    of a vendor section context.

    A `set community` value is a community unless it is a BGP community list outside an SNMP section. ``sections`` is
    the section context of a vendor plugin: ``snmp()`` tells whether the current line is inside an SNMP section and
    ``line(value, match, cursor)`` reads a `config`, `end` or `set name` line and returns the new cursor (the lines
    before it are skipped) and a span or None. Without it the other lines stay and no line is inside an SNMP section.
    """
    spans, cursor = [], 0
    lines = value.replace("\r", "\n")
    for match in _SNMP_LINE.finditer(lines):
        if match.start() < cursor:
            continue
        command = match.group(2).lower()
        if command.startswith("set") and command.split()[1] == "community":
            end = lines.find("\n", match.end())
            end = len(value) if end < 0 else end
            credential = value[match.end():end].strip()
            snmp_context = sections is not None and sections.snmp()
            if (credential and not _bgp_set_community(credential, snmp_context=snmp_context)
                    and credential != "<REDACTED>" and not _CREDENTIAL_MARKER.fullmatch(credential)):
                spans.append((match.end(), end, "community"))
        elif sections is not None:
            cursor, span = sections.line(value, match, cursor)
            if span is not None:
                spans.append(span)
    return spans


SNMP_STATUS_SECRET = re.compile(
    r"(?i)(\bSNMP\s+community\s+string\s+(?:configured|is)\s*[:=]\s*)\S+"
)
# In log output, credential syntax must identify the value itself. Operational
# words such as community, authentication and token also occur in diagnostics.
_LOG_QUOTED = r"""(?:"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*')"""
_LOG_VALUE = rf"""(?:{_LOG_QUOTED}|[^\s,;"']+)"""
_LOG_CLI_VALUE = rf"""(?:{_LOG_QUOTED}|[^\s"'][^\s]*)"""
_LOG_TACACS_KEY = re.compile(
    rf"(?im)^[ \t]*tacacs-server[ \t]+key(?:[ \t]+[067](?=[ \t]+\S))?[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)
_LOG_COMMAND_END = r"[^\r\n]*?\S(?=[ \t]*$)"
_LOG_CREDENTIAL = re.compile(
    rf"(?i)(?<![\w?&-])(?<!http_qry=)(?<!http_qry=\")(?<!http_qry=')"
    rf"(?:password|passwd|passphrase|secret|psk(?:secret)?|(?:pre[-_]shared|private)[-_]key|"
    rf"(?:access|refresh|api|auth)[-_]token|api[-_]key|snmp[-_]community)[\"']?[ \t]*[:=][ \t]*"
    rf"(?P<value>{_LOG_VALUE})"
)
_LOG_BAD_COMMUNITY = re.compile(
    rf"(?i)\b(?:(?P<bare>bad[ \t]+(?:SNMP[ \t]+)?|SNMP\.[\w.]*AuthFail>[^\r\n]*?\b)"
    rf"|(?:incorrect|invalid|unknown)[ \t]+(?:SNMP[ \t]+)?)community"
    rf"(?:[ \t]+(?:name|string)\b)?(?![ \t]+(?:name|string)\b)"
    rf"(?:[ \t]*(?:\([ \t]*|[:=][ \t]*|(?=[\"']))|(?(bare)[ \t]+|(?!)))"
    rf"""(?P<value>{_LOG_QUOTED}|[^\s,;()"'=:][^\s,;()]*)"""
)
_LOG_AUTHFAIL_COMMUNITY = re.compile(
    r"(?im)\bSNMP\.[\w.]*AuthFail>[^\r\n]*?\bcommunity(?:[ \t]+(?:name|string))?"
    r"[ \t]*\([ \t]*(?:(?P<addressed>[^\r\n]*\S)(?=[ \t]*,[ \t]+(?:\d{1,3}(?:\.\d{1,3}){3}|"
    r"[\da-f]*:[\da-f:.]+(?:%[\w.-]+)?)[ \t]*\))|(?P<value>[^\r\n]*\S)(?=[ \t]*\)[ \t]*$))"
)
_LOG_HTTP_AUTHORIZATION = re.compile(
    r"(?i)\bAuthorization[ \t]*:[ \t]*(?:Basic|Bearer)[ \t]+(?P<value>[A-Za-z0-9._~+/=-]+)"
)
# The secret query parameters of class url-secret, and `secret` (the OTP seed of an otpauth:// URI).
_LOG_HTTP_QUERY = re.compile(
    r"""(?i)(?:[?&]|(?<![\w-])http_qry=["']?)(?:token|apikey|api_key|access_token|sig|signature|password|secret)="""
    r"""(?P<value>[^&#\s"'<>]+)"""
)
# The token in the path of an incoming webhook URL (class url-secret, netops_core.secret_classes.WEBHOOK_PATH_FORMS):
# a service logs the URL it posts to (journalctl, systemctl status, FortiOS automation logs).
_LOG_WEBHOOK_PATHS = tuple(re.compile(r"(?i)(?<![A-Za-z0-9.-])(?:" + prefix + r")(?P<value>" + token + ")")
                           for prefix, token in WEBHOOK_PATH_FORMS)
_LOG_HTTP_AUTH_PARAMETER = rf"""[\w-]+[ \t]*=[ \t]*(?:{_LOG_QUOTED}|[^\s,;"']+)"""
_LOG_HTTP_STRUCTURED_AUTH = re.compile(
    rf"""(?i)\bAuthorization["']?[ \t]*[:=][ \t]*(?:Digest|OAuth)[ \t]+"""
    rf"(?P<value>{_LOG_HTTP_AUTH_PARAMETER}(?:[ \t]*,[ \t]*{_LOG_HTTP_AUTH_PARAMETER})*)"
)
def _log_value_edit(match, name="value"):
    start, end = match.span(name)
    value = match[name]
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        start, end = start + 1, end - 1
    return start, end, "<REDACTED>"
# The value after `community` only in SNMP syntax: `snmp community X` (Junos `set snmp community X`), `snmp-server
# community X` also inside a line (SNMP_CLI_SECRET takes it at a line start) and the net-snmp
# directives `rocommunity`, `rwcommunity`, `rocommunity6` and `rwcommunity6`. `community` alone is a BGP word
# (`Community: 65000:100`, `BGP community entries`, `community-list`) and stays.
COMMUNITY_VALUE_SECRET = re.compile(
    r"(?i)((?<![\w-])(?:snmp(?:-server)?[ \t]+community|r[ow]community6?)[ \t]+)"
    r"(?!string\b|add[ \t]+[^\r\n]*\bname[ \t]*=|create[ \t]+(?=\S))"
    r"(?:" + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED + r"""|(?:(?!snmp(?:-server)?[ \t]+community|\\[nrt"])[^\s"'])+)"""
)
# An SNMP authentication failure that names the community: `bad community name (X)`, `bad community (X, 192.0.2.5)`.
SNMP_BAD_COMMUNITY = re.compile(
    rf"(?i)\bbad[ \t]+(?:SNMP[ \t]+)?community(?:[ \t]+(?:name|string))?[ \t]*\([ \t]*"
    rf"(?P<value>{_LOG_QUOTED}|[^\s,;()]+)"
)
CLI_OPTION_SECRET = re.compile(
    r"(?i)((?<!\S)--(?:password|passwd|secret|token|api-key|api-token|access-token)(?:=|[ \t]+))(?:"
    + _DOUBLE_QUOTED + "|" + _SINGLE_QUOTED + r"|\S+)"
)
# A shadow, passwd or htpasswd line `NAME:HASH[:…]`: NAME is an account name (no path, no blank). A crypt hash keeps
# its scheme, parameters and salt (`$apr1$salt$`, `$6$rounds=5000$salt$`) and only the hash value is hidden; a locked
# or empty marker (`!`, `*`, `!!`) is hidden whole as before. A grep listing `path:*.* @@192.0.2.50:514` is no hash.
SHADOW_HASH = re.compile(
    r"(?m)^([ \t]*[^\s:]+:(?:[!*]*(?:\$[^$:\s]*)+\$|(?=[!*])))(?:(?<=\$)[^$:\s]+(?=:|[ \t\r]*$)"
    r"|[!*][^:\s]*(?=:))"
)
def _json_text(text) -> bool:
    """A raw JSON document: its quotes and escaped line breaks end a value."""
    return str.lstrip(text)[:1] in ("{", "[")


# HTTP credentials in free text (secret classes `http-credential` and `url-secret`), fail closed (1.0.24). Of an
# Authorization or Proxy-Authorization header only the label and a scheme (a closed list, as in
# netops_core.secret_classes) stay; the rest of its value is one `<REDACTED>`. A Cookie value is masked whole, a
# Set-Cookie value too, except standard attributes at its end. No parameter of a value is parsed and no other header
# is looked for inside a value. `X-Api-Key` and `*-token` headers, the password of URL userinfo and the query
# parameters of the class are masked as before.
_HTTP_SCHEMES = frozenset((
    "basic", "bearer", "digest", "negotiate", "ntlm", "token", "ssws", "aws4-hmac-sha256", "hoba", "mutual",
    "oauth", "dpop", "gnap", "privatetoken", "concealed", "vapid", "scram-sha-1", "scram-sha-256", "kerberos"))
# A word that names a setting, not a credential, as the whole value of `Authorization:` (AAA status lines).
_HTTP_NOT_CREDENTIAL = frozenset(("none", "unknown", "n/a", "-", "enabled", "enable", "disabled", "disable", "local",
                                  "required", "default", "exec", "commands", "console", "config-commands"))
# In a raw JSON text a tab of a header line is an escape (`\t`) that separates like a blank, and a header label may
# follow an escaped line break or tab.
_HTTP_BLANK = r"(?:[ \t]|\\t)"
_HTTP_LABEL_START = r"(?:(?<![\w-])|(?<=\\[nrt]))"
# A label (also a quoted or escaped-quoted JSON key) with its blanks; the pattern runs to the line end, the value
# itself ends where _http_value says.
HTTP_AUTHORIZATION = re.compile(
    rf"""(?i)({_HTTP_LABEL_START}(?:proxy-)?authorization(?:\\?["'])?{_HTTP_BLANK}*[:=]{_HTTP_BLANK}*)[^\r\n]*""")
HTTP_COOKIE = re.compile(
    rf"""(?i)({_HTTP_LABEL_START}(set-)?cookie(?:\\?["'])?{_HTTP_BLANK}*:{_HTTP_BLANK}*)[^\r\n]*""")
# The end of a value. In a JSON document: the closing quote of its JSON string (an escaped quote is no end) or an
# escaped line break. In other text: the line end or a double quote that closes the field around the header (a JSON,
# log or shell field): a blank, a separator, a closing bracket or the end follows it and no parameter or cookie list
# item (`, name=`, `; name=`) comes after it on the line (in doubt the value runs on). A double quote right after `=`
# opens a quoted value (Digest/OAuth parameter, cookie), which runs to its own closing quote or the line end; an
# escaped character and an apostrophe never end a value.
_HTTP_FIELD_END = r"""[\s,;)\]}]|\Z"""
_HTTP_LINE_END = re.compile(r"[\r\n]|\Z")
_HTTP_LIST_ITEM = re.compile(rf"""[,;]{_HTTP_BLANK}*[\w-]+\*?{_HTTP_BLANK}*=""")
_HTTP_JSON_STRING = re.compile(r'"(?:\\.|[^"\\])*"', re.S)
_HTTP_JSON_VALUE = re.compile(r'(?:\\[^nr]|[^"\\\r\n])*')
_HTTP_TEXT_VALUE = re.compile(
    rf'''(?:\\[^\r\n]?|={_HTTP_BLANK}*"(?:\\[^\r\n]?|[^"\\\r\n])*"?|"(?!{_HTTP_FIELD_END})|[^"\\\r\n])*''')
# A Basic or Bearer credential is one token68 (RFC 7235, RFC 6750): its `=` padding before a double quote that closes
# the field opened before the label (an odd number of double quotes, escapes aside, on the line before the value) ends
# the value there; that quote opens no quoted parameter value.
_HTTP_TOKEN68 = re.compile(rf'''(?i)(?:basic|bearer){_HTTP_BLANK}+[A-Za-z0-9._~+/-]+=+(?="(?:{_HTTP_FIELD_END}))''')
_HTTP_QUOTE_OR_ESCAPE = re.compile(r'\\.|"')
# A quote (also an escaped one) that opens a value right after the label; one that a separator, a closing bracket or
# the line end follows, with no list item after it, closes an empty value instead (`msg="x Authorization=",`).
_HTTP_VALUE_QUOTE = re.compile(r"""\\?["'](?P<empty>(?=[,;)\]}\r\n]|\Z))?""")
_HTTP_SCHEME = re.compile(rf"([A-Za-z][\w.+-]*)(?:{_HTTP_BLANK}+|\Z)")
_HTTP_TRAILING_BLANKS = re.compile(rf"{_HTTP_BLANK}*\Z")
# Standard Set-Cookie attributes at the end of the value (RFC 6265, RFC 6265bis); anything else at the end (in doubt)
# keeps the whole value masked.
_HTTP_SET_COOKIE_ATTRIBUTES = re.compile(
    rf"""(?i)(?:;{_HTTP_BLANK}*(?:path=[^;\s"'\\]*|domain=[\w.-]*|max-age=-?\d+|samesite=(?:strict|lax|none)|"""
    rf"""expires=[\w ,:-]*?\d\d:\d\d(?::\d\d)?(?:[ \t]+[A-Za-z]{{2,5}})?|secure|httponly|partitioned){_HTTP_BLANK}*)+\Z""")
HTTP_TOKEN_HEADER = re.compile(
    rf"""(?i)({_HTTP_LABEL_START}(?:x-api-key|[\w-]+-token)["']?{_HTTP_BLANK}*:{_HTTP_BLANK}*["']?)(?!<REDACTED)"""
    rf"""((?:(?!\\[nrt])[^\s"',;])+)""")
URL_USERINFO = re.compile(r"""(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@"'<>]*:)(?!<REDACTED>@)([^@\s/"'<>]+)(?=@)""")
URL_QUERY_SECRET = re.compile(
    r"""(?i)([?&](?:token|apikey|api_key|access_token|sig|signature|password)=)(?!<REDACTED>)([^&#\s"'<>]+)""")


def _masked(value: str) -> str:
    """`<REDACTED>` for a value, keeping a value that is already a redaction token."""
    return value if _MARKERS_ONLY.fullmatch(value) else "<REDACTED>"


def _http_json_strings(text):
    """The (start, end) of each string of ``text`` if it is a JSON document, else None."""
    if not _json_text(text):
        return None
    try:
        json.loads(str.__str__(text))
    except (ValueError, RecursionError):
        return None
    return [match.span() for match in _HTTP_JSON_STRING.finditer(text)]


def _http_value(text, start, strings):
    """(start, end) of the header value at ``start`` (after the label and its blanks), None without a value."""
    if strings is not None:
        index = bisect.bisect_right(strings, (start, len(text) + 1)) - 1
        if index < 0 or not strings[index][0] <= start < strings[index][1]:
            return None  # a JSON value that is no string: null, a number, an object
        low = start + 1 if strings[index][0] == start else start
        return low, _HTTP_JSON_VALUE.match(text, low, strings[index][1] - 1).end()
    line = _HTTP_LINE_END.search(text, start).start()
    last = max((item.start() for item in _HTTP_LIST_ITEM.finditer(text, start, line)), default=-1)
    quote = _HTTP_VALUE_QUOTE.match(text, start)
    if quote:
        if quote["empty"] is not None and last < 0:
            return None
        start = quote.end()
    token = _HTTP_TOKEN68.match(text, start, line)
    if token and _http_open_field(text, start):
        end = token.end()
    else:
        end = _HTTP_TEXT_VALUE.match(text, start).end()
    while end < last:
        # A quote before a list item of the line closes no field: the value runs on after it.
        end = _HTTP_TEXT_VALUE.match(text, end + 1).end()
    return start, end


def _http_open_field(text, start):
    """Whether a double quote opened before ``start`` on its line is still open (escaped characters aside)."""
    line = max(text.rfind("\n", 0, start), text.rfind("\r", 0, start)) + 1
    quotes = [match for match in _HTTP_QUOTE_OR_ESCAPE.finditer(text, line, start) if match.group() == '"']
    return len(quotes) % 2 == 1


def _http_header_edits(pattern, text, start, stop, strings, mask):
    """(start, end, `<REDACTED>`) of each header value of ``pattern`` in text[start:stop], as ``mask`` keeps it."""
    label = pattern.search(text, start, stop)
    while label is not None:
        end = label.end(1)
        bounds = _http_value(text, end, strings)
        if bounds is not None:
            end = max(end, bounds[1])
            low, high = mask(text, *bounds, label)
            value = text[low:high]
            if value and not _MARKERS_ONLY.fullmatch(value):
                yield low, high, "<REDACTED>"
        label = pattern.search(text, end, stop)


def _authorization_value(text, start, end, label):
    """The masked part of an Authorization value: all of it after a scheme; a setting word alone stays."""
    scheme = _HTTP_SCHEME.match(text, start, end)
    low = scheme.end() if scheme and scheme[1].lower() in _HTTP_SCHEMES else start
    high = _HTTP_TRAILING_BLANKS.search(text, low, end).start()
    if low == start and text[low:high].lower() in _HTTP_NOT_CREDENTIAL:
        return low, low
    return low, high


def _cookie_value(text, start, end, label):
    """The masked part of a Cookie value (all of it) or a Set-Cookie value (all but its standard attributes)."""
    high = _HTTP_TRAILING_BLANKS.search(text, start, end).start()
    if label[2]:
        attributes = _HTTP_SET_COOKIE_ATTRIBUTES.search(text, start, high)
        if attributes:
            high = attributes.start()
    return start, high


def _replace_headers(match, mask):
    """The text of ``match`` (a label to the line end) with every header value of its pattern in it masked."""
    text, start, stop = match.string, match.start(), match.end()
    parts, cursor = [], start
    for low, high, replacement in _http_header_edits(match.re, text, start, stop, _http_json_strings(text), mask):
        parts += [text[cursor:low], replacement]
        cursor = high
    return "".join(parts) + text[cursor:stop]


def _replace_authorization(match):
    return _replace_headers(match, _authorization_value)


def _replace_cookie(match):
    return _replace_headers(match, _cookie_value)


def _replace_value(match):
    """The value group (the last group) of ``match`` masked, the rest kept."""
    index = match.re.groups
    start, end = match.start(index) - match.start(), match.end(index) - match.start()
    return match.group(0)[:start] + _masked(match.group(index)) + match.group(0)[end:]


def _replace_snmp_user(match):
    """NET_SNMP_CREATE_USER: both passphrases, the algorithms stay."""
    result = match.group(1) + _masked(match.group(2))
    if match.group(3) is not None:
        result += match.group(3) + _masked(match.group(4))
    return result


def _replace_pve_token(match):
    """PVE_TOKEN: the token value, which in a raw JSON text ends at an escaped tab or line break."""
    value = re.match(r"(?:(?!\\[nrt]).)*", match.group(2)).group(0)
    if not value:
        return match.group(0)
    return match.group(1) + _masked(value) + match.group(2)[len(value):]


def _mask_http_headers(pattern, value, mask):
    """Every header value of ``pattern`` in ``value`` masked as ``mask`` keeps it."""
    if not pattern.search(value):
        return value
    changes = list(_http_header_edits(pattern, value, 0, len(value), _http_json_strings(value), mask))
    return edits(value, changes) if changes else value


def _http_credentials(value):
    value = _mask_http_headers(HTTP_AUTHORIZATION, value, _authorization_value)
    value = sub(PVE_TOKEN, _replace_pve_token, value)
    value = _mask_http_headers(HTTP_COOKIE, value, _cookie_value)
    value = sub(HTTP_TOKEN_HEADER, _replace_value, value)
    value = sub(URL_USERINFO, _replace_value, value)
    # The token in the path of an incoming webhook URL (url-secret, netops_core.secret_classes.WEBHOOK_PATH_FORMS).
    for pattern in WEBHOOK_PATH_SECRETS:
        value = sub(pattern, _replace_value, value)
    return sub(URL_QUERY_SECRET, _replace_value, value)

PRIVATE_PEM = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)
# Log text: any armor label that ends in PRIVATE KEY, also without a blank before PRIVATE (`RSAPRIVATE KEY`), as the
# product's KEY_BEGIN. The log paths keep their text from the product (device_logs.strip_log_output), so this rule is
# their only guard; the response chain keeps PRIVATE_PEM (an unclosed block there runs to the end of a raw JSON text).
LOG_PRIVATE_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)


def _replace_credential(match):
    value = match.group(0)[len(match.group(1)):]
    if _CREDENTIAL_MARKER.fullmatch(value) or _quoted_marker(value):
        return match.group(0)
    return match.group(1) + '<REDACTED>'


def _quoted_marker(value: str) -> bool:
    """A value that is already one redaction token in its quotes (`"<REDACTED>"`): the quotes stay."""
    return (len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]
            and _MARKERS_ONLY.fullmatch(value[1:-1]) is not None)

_MARKER = r"(?:<REDACTED>|<REDACTED:credential#[1-9][0-9]*>|\[REDACTED\]|<PRIVATE-KEY-REDACTED>)"
_MARKERS_ONLY = re.compile(_MARKER + r"(?:[ \t]+" + _MARKER + r")*")
_MARKER_FIRST = re.compile("(" + _MARKER + r"[ \t]+)(.+)", re.S)
def _replace_quoted(match: re.Match[str]) -> str:
    return match.group("prefix") + '"<REDACTED>"'


def _quoted_only(replace):
    def apply(match: re.Match[str]) -> str:
        if match.string.startswith(('"', "'"), match.end(1)):
            return replace(match)
        return match.group(0)
    return apply


def _next_label(value: str, position: int, chunk: int) -> re.Match[str] | None:
    while position < len(value):
        found = SECRET_LABEL.search(value, position, min(len(value), position + chunk + LABEL_OVERLAP))
        if found is not None:
            return found
        position += chunk
    return None


def _assigned(pattern: re.Pattern[str], replace, value: str, chunk: int = LABEL_CHUNK) -> str:
    value = value if isinstance(value, Marked) else str.__str__(value)
    changes = _assigned_changes(pattern, replace, value, chunk)
    return edits(value, changes) if changes or not isinstance(value, Marked) else value


def _assigned_changes(pattern: re.Pattern[str], replace, value: str, chunk: int = LABEL_CHUNK) -> list:
    changes, cursor, position = [], 0, 0
    closing_quotes = None
    while True:
        label = _next_label(value, position, chunk)
        if label is None:
            break
        start = label.start()
        match = None
        if start - 1 >= cursor and value[start - 1] in "\"'":
            match = pattern.match(value, start - 1)
        if match is None:
            match = pattern.match(value, start)
        if match is None:
            position = start + 1
            continue
        # An empty token at the end of a JSON string has no value. Neither pass may
        # take its closing quote for an opening quote or consume a sibling field.
        if match["prefix"].lower().endswith("token=") and value[match.end("prefix")] == '"':
            if closing_quotes is None:
                try:
                    json.loads(value)
                except (ValueError, RecursionError):
                    closing_quotes = set()
                else:
                    closing_quotes = {token.end() - 1 for token in _spans._JSON_STRING.finditer(value)}
            if match.end("prefix") in closing_quotes:
                position = match.end("prefix") + 1
                continue
        changes.append((match.start(), match.end(), replace(match)))
        cursor = position = match.end()
    return changes


# CSI and bounded, terminated ANSI strings on one line, then single ESC
# controls. An unfinished/overlong string loses only its ESC introducer.
ANSI_STRING_LIMIT = 4096
ANSI_CONTROL = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]"
    rf"|\][^\x07\x1b\r\n]{{0,{ANSI_STRING_LIMIT}}}(?:\x07|\x1b\\)"
    rf"|[PX^_][^\x1b\r\n]{{0,{ANSI_STRING_LIMIT}}}\x1b\\"
    r"|[ -/]*[0-~])"
)
C0_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f]")


def strip_terminal_controls(value: str) -> str:
    """Drop terminal escape sequences, C0 controls except newline and tab and the Unicode format characters
    (``netops.redaction.FORMAT_CONTROL``: bidi controls, zero-width characters), so none of them hides a label from a
    rule or reorders the text for a reader."""
    return sub(FORMAT_CONTROL, "", sub(C0_CONTROL, "", sub(ANSI_CONTROL, "", value)))


_CREDENTIAL_MARKER = re.compile(r'<REDACTED:credential#[1-9][0-9]*>')


def mask_known_secrets(output: str, known: Iterable[str]) -> str:
    """Mask the normalized known secret forms (longest first) in a device log, keeping the redaction markers.

    ``known`` is what the role makes of the enrolled secrets (``proxy_sanitize._normalize_secrets``); a log gets no
    configuration rules.
    """
    known = tuple(known)
    if not known:
        return output
    markers = r"<(?:REDACTED|user-redacted)>"
    pattern = re.compile(markers + "|(?P<secret>" + "|".join(map(re.escape, known)) + ")")
    return edits(output, [(match.start(), match.end(), "<REDACTED>")
                          for match in pattern.finditer(output) if match["secret"]])


# Public names for the plugins and the role (the underscore names are those of 1.0.23).
json_text = _json_text
bgp_set_community = _bgp_set_community
CREDENTIAL_MARKER = _CREDENTIAL_MARKER
LOG_QUOTED = _LOG_QUOTED
LOG_VALUE = _LOG_VALUE
LOG_CLI_VALUE = _LOG_CLI_VALUE
LOG_TACACS_KEY = _LOG_TACACS_KEY
LOG_HTTP_STRUCTURED_AUTH = _LOG_HTTP_STRUCTURED_AUTH
