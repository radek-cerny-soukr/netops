"""Cisco configuration streams, strict views, history sources and credential rules."""

from __future__ import annotations

from functools import partial
import re
from types import SimpleNamespace

from netops_core.disclosure.sanitize_rules import (
    _MARKERS_ONLY, _MARKER_FIRST, _quoted_marker, _replace_credential, strip_terminal_controls,
)
from netops_core.disclosure.tracked_spans import sub
from netops_core.host import HostUnavailable


# Same marker as secret_syntax_indented.REDACTED. Profile declarations need
# the marker before the decoder or its syntax is loaded.
config_indented__NXOS_MARKER = '<REDACTED>'
config_indented___NXOS_BANNER = re.compile(r'banner[ ]+[a-z][a-z0-9-]{0,31}[ ]+(.+)', re.S)
config_indented___NXOS_HEADER = re.compile(r'!Command: show running-config[ ]*')
_stream = None
_load_stream = None


def bind_stream_loader(load):
    """The role may supply its decoder lazily, before any adapter is selected."""
    global _load_stream
    _load_stream = load


def _stream_services():
    if _stream is None and _load_stream is not None:
        _load_stream()
    if _stream is None:
        raise HostUnavailable("configuration decoder")
    return _stream


def bind_stream(*, bind_redactor, decoder, caret, printable):
    global _stream
    _stream = SimpleNamespace(bind_redactor=bind_redactor, decoder=decoder, caret=caret, printable=printable)


class config_indented__NxosStreamRedactor:
    """Cisco NX-OS ``show running-config``: two-space indentation, no ``!`` separators, no ``end``."""

    MARKER = config_indented__NXOS_MARKER
    DIALECT = 'cisco-nxos'
    RULES = 'nxos'
    UNIT = 2

    def __new__(cls, *args, **kwargs):
        # The adapter can derive its comparison consumers before the role is
        # loaded. Bind the concrete class so their super() calls reach the decoder.
        return object.__new__(_stream_services().bind_redactor(cls))

    def _preamble(self, line, end):
        # The first non-blank line must be the exact command frame; anything else is not a verified
        # start of a running-config.
        if not config_indented___NXOS_HEADER.fullmatch(line):
            raise ValueError('missing running-config header')
        self._out(self._masker.text(line), end)
        return True

    def _end(self, line, end):
        return False  # NX-OS prints no 'end'; an unindented 'end' is an ordinary statement

    def _banner(self, line, end):
        match = config_indented___NXOS_BANNER.fullmatch(line)
        if match is None:
            raise ValueError('unknown banner form')
        rest = match.group(1)
        if _stream.caret.match(rest):
            delimiter = rest[:2]
        elif _stream.printable.match(rest):
            delimiter = rest[0]
        else:
            raise ValueError('unknown banner delimiter')
        self._commands = False
        self._open('banner', line, end)
        if delimiter in rest[len(delimiter):]:
            self._block = None
        else:
            self._delimiter = delimiter

    def _heredoc(self, body):
        return False

    def _last_line(self):
        # A last physical line without a line ending may be truncated: not a complete stream.
        raise self._failure('stream-incomplete')

    def _complete(self):
        return self._phase == 'body'


NxosStreamRedactor = config_indented__NxosStreamRedactor
config_indented__NxosStreamRedactor__MARKER = config_indented__NxosStreamRedactor.MARKER
config_indented__NxosStreamRedactor__DIALECT = config_indented__NxosStreamRedactor.DIALECT
config_indented__NxosStreamRedactor__RULES = config_indented__NxosStreamRedactor.RULES
config_indented__NxosStreamRedactor__UNIT = config_indented__NxosStreamRedactor.UNIT
config_indented__NxosStreamRedactor___preamble = config_indented__NxosStreamRedactor._preamble
config_indented__NxosStreamRedactor___end = config_indented__NxosStreamRedactor._end
config_indented__NxosStreamRedactor___banner = config_indented__NxosStreamRedactor._banner
config_indented__NxosStreamRedactor___heredoc = config_indented__NxosStreamRedactor._heredoc
config_indented__NxosStreamRedactor___last_line = config_indented__NxosStreamRedactor._last_line
config_indented__NxosStreamRedactor___complete = config_indented__NxosStreamRedactor._complete


config_visibility__SECTION_PLATFORMS = frozenset(("cisco_ios", "cisco_xe", "cisco_nxos"))
_visibility = None


def bind_visibility(*, configuration, disclosure, _project, _whole_text, _strict_fields):
    global _visibility
    _visibility = SimpleNamespace(configuration=configuration, disclosure=disclosure, project=_project,
                                  whole_text=_whole_text, strict_fields=_strict_fields)


def _nxos_frame():
    from . import config_cisco_nxos_adapter
    return "!Command: " + config_cisco_nxos_adapter.COMMAND + "\n"


def __getattr__(name):
    if name == "config_visibility__NXOS_FRAME":
        return _nxos_frame()
    if name in ("config_indented___MaskingStreamRedactor__RULES", "config_indented___MaskingStreamRedactor____init__"):
        decoder = _stream_services().decoder
        return getattr(decoder, name.removeprefix("config_indented___MaskingStreamRedactor__"))
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def config_visibility___snapshot_projection(platform: str, snapshot):
    return (_nxos_frame()
            if platform == "cisco_nxos" and "comparison_view" in dict(snapshot.metadata) else "")


def config_visibility___view(platform):
    return platform in config_visibility__SECTION_PLATFORMS


def config_visibility__capture_section(auth, identity: str, platform: str, section: str, whole, stored, firmware) -> None:
    """At the capture of a Cisco section in the strict mode: store the section selected from the strict view of the
    whole capture as the strict view of the section snapshot (``stored``: its standard text)."""
    from . import config_cisco_projection

    if _visibility is None:
        raise HostUnavailable("configuration visibility")
    configuration, disclosure = _visibility.configuration, _visibility.disclosure
    _project, _whole_text, _strict_fields = _visibility.project, _visibility.whole_text, _visibility.strict_fields
    if disclosure.mode(auth.alias) != disclosure.STRICT:
        return
    configuration._budget(8 * whole.total)
    projection = _project(platform, _whole_text(whole), firmware, "read")
    selected, matches = config_cisco_projection.select(configuration.strict_content(projection.text), platform,
                                                       section, auth.redaction_secrets)
    configuration.put_strict_view(auth, identity, platform, configuration.content_digest(stored),
                                  projection.strict_layer, _whole_text(selected),
                                  {**_strict_fields(projection), "section_matches": matches})


def device_logs___other_log_queries(_LOG_MESSAGES):
    return {
        "cisco_ios": _LOG_MESSAGES | {"log_warnings"},
        "cisco_xe": _LOG_MESSAGES | {"log_warnings"},
        "cisco_nxos": _LOG_MESSAGES,
    }


device_logs___unparsed_lines_coverage = ("cisco_ios", "cisco_xe", "cisco_nxos")


history_kinds__OTHER_SOURCE_UNMEASURED = {
    # Cisco DHCP snooping gives remaining seconds, with no host name or absolute expiry.
    **{(profile, "dhcp_snooping_binding"): frozenset({"hostname", "expiry"})
       for profile in ("cisco_ios", "cisco_xe", "cisco_nxos")},
}


def history_kinds__source_unmeasured():
    return history_kinds__OTHER_SOURCE_UNMEASURED


login_pseudonyms___CONFIG_PLATFORMS = {
    "cisco_ios": "cisco_ios", "cisco_xe": "cisco_xe", "cisco_nxos": "cisco_nxos",
}


def login_pseudonyms__snapshot_accounts():
    return login_pseudonyms___CONFIG_PLATFORMS


engine_config____getattr__ = ('cisco_ios', 'cisco_xe', 'cisco_nxos')


def engine_config___config_read(auth, section, include_all, snapshot_id, offset, limit, redaction,
                                include_defaults, view, platform, *, persist, _engine, host):
    from . import family_cisco_engine
    return family_cisco_engine._ios_config_read(
        auth, section, include_all, snapshot_id, offset, limit, redaction,
        include_defaults, view, platform, persist=persist, _engine=_engine, host=host)


def engine_config__config_diff(platform, base_snapshot, other_snapshot, startup):
    return platform in startup and (base_snapshot, other_snapshot) == ('startup', 'running')


def engine_config__config_diff__junos_live_diff(*, _engine):
    from . import family_cisco_engine
    return partial(family_cisco_engine._ios_identity, _engine=_engine)


def bind_capture(platform, *, bind_adapter, bind_visibility):
    if platform == "cisco_nxos":
        bind_adapter()
    if platform in config_visibility__SECTION_PLATFORMS:
        bind_visibility()


sanitize__CISCO_ENABLE_SECRET = re.compile(
    r"(?im)(?<!\S)(enable[ \t]+(?:secret|password)(?:[ \t]+\d+)?[ \t]+)\S+"
)
# 1.0.8 rule, kept unchanged; it is used only by the 1.0.8 floor (_floor_1_0_8_ranges),
# which matches any whitespace (also NBSP, Unicode spaces and a line break) between tokens.
sanitize__CISCO_USER_SECRET = re.compile(
    r"(?im)^([^\S\n]*username\s+\S+\s+(?:password|secret)(?:\s+\d+)?\s+)\S+"
)
# NX-OS show snmp includes community credentials in the first table column.
sanitize__NXOS_SNMP_COMMUNITY_TABLE = re.compile(
    r"(?im)^([ \t]*Community[ \t]+(?:Group|<REDACTED>)[ \t]*/[ \t]*Access\b[^\r\n]*\r?\n)"
    r"((?:[ \t]*[^ \t\r\n][^\r\n]*(?:\r?\n|$))+)"
)
sanitize___NXOS_SNMP_PAGER_SUFFIX = re.compile(r"(?i)--More--[ \t]*(?=\r?\n?\Z)")
# Labels occasionally returned by management diagnostics; mask their complete value
# before the legacy community rule can consume just the word "name".
sanitize__CISCO_MANAGEMENT_SECRET = re.compile(
    r"(?im)^([ \t]*(?:(?:SNMP[ \t]+)?community[ \t]+(?:name|string)|"
    r"(?:shared|encryption)[ \t]+(?:key|secret))[ \t]*[:=][ \t]*)"
    r"[^\r\n]*?\S(?=[ \t]*(?:--More--)?[ \t]*\r?$)"
)
sanitize__CISCO_TYPE7_SECRET = re.compile(r"(?im)(\b(?:key|key-string|md5|password)[ \t]+7[ \t]+)\S+")


# SA status normally prints algorithms, lifetimes and identifiers. Keep any unexpected
# labeled key material out of the raw output, hashes and subsequently derived records.
sanitize___CISCO_SA_SECRET = re.compile(
    r"(?i)(\b(?:(?:pre[- ]shared|auth(?:entication)?|enc(?:ryption)?|integrity|session|inbound|outbound)"
    r"[ -]+)?(?:key(?:[ -]+(?:value|material))?|psk(?:secret)?|SK_[A-Za-z]{1,4})[ \t]*[:=][ \t]*)"
    r"[^\r\n]*"
)
# A wrapped key can end immediately before a suffix, so consume the full hex run.
sanitize___CISCO_SA_HEX = r"(?:0x)?[0-9a-f]{2,}+"
sanitize___CISCO_SA_CONTINUATION = re.compile(rf"[ \t:\-]*+{sanitize___CISCO_SA_HEX}(?:[ \t:\-]++{sanitize___CISCO_SA_HEX})*+", re.I)


def sanitize__redact_cisco_sa_keys__mask(match):
    pager = sanitize___NXOS_SNMP_PAGER_SUFFIX.search(match[0])
    return match[1] + "<REDACTED>" + ("\n" + pager[0].strip() if pager else "")


def sanitize__redact_cisco_sa_keys(text: str) -> str:
    text = strip_terminal_controls(text.replace("\r\n", "\n"))
    lines = []
    in_key = False
    for line in text.split("\n"):
        if in_key and sanitize___NXOS_SNMP_PAGER_SUFFIX.fullmatch(line.strip()):
            lines.append(line)
            continue
        continuation = in_key and sanitize___CISCO_SA_CONTINUATION.match(line)
        if continuation:
            # Keep any public suffix on its own line so a terminal pager still counts after an LF.
            line = line[continuation.end():].lstrip(" \t")
            if not line:
                continue
        cleaned, labels = sanitize___CISCO_SA_SECRET.subn(sanitize__redact_cisco_sa_keys__mask, line)
        in_key = bool(labels or continuation)
        lines.append(cleaned)
    return "\n".join(lines)


def sanitize___replace_enable(match):
    """CISCO_ENABLE_ACCOUNT_SECRET: a marker taken as the first of two tokens stays (verification).

    A later pass (the fixed point of the response chain) sees `enable secret <REDACTED>
    <REDACTED>`; joining both markers would let the 1.0.8 rule take what follows the
    last one (for example the closing quote of a JSON string). Otherwise the value is
    hidden whole; what a later rule of the 1.0.8 chain hid after it stays hidden through
    the floor of that chain (verification, _redact_credentials, redact_response).
    """
    value = match.group(0)[len(match.group(1)):]
    if _MARKERS_ONLY.fullmatch(value):
        return match.group(0)
    first = _MARKER_FIRST.fullmatch(value)
    if first:
        return match.group(1) + first.group(1) + "<REDACTED>"
    return _replace_credential(match)


_log = None


def bind_log(*, commands, management, mask_other, _mask_log_values):
    global _log
    _log = SimpleNamespace(commands=commands, management=management, mask_other=mask_other,
                           mask_values=_mask_log_values)


def _log_services():
    if _log is None:
        raise HostUnavailable("log masking")
    return _log


def sanitize___mask_community_rows(match):
    _cisco_mgmt = _log_services().management()
    return match[1] + "\n".join(_cisco_mgmt._mask_nxos_snmp_cell(line) for line in match[2].split("\n"))


def sanitize__CISCO_USER_ACCOUNT_SECRET(*, _SECRET_TYPE, _LINE_CREDENTIAL):
    # `username NAME [privilege N] [role ROLE] [algorithm-type ALG] password|secret [TYPE] VALUE`.
    # The type stays visible; the whole hash/value is the secret.
    # Everything the 1.0.8 rule hid stays hidden through the 1.0.8 floor in _redact_credentials.
    return re.compile(
        r"(?im)^([ \t]*username[ \t]+\S+(?:[ \t]+(?:privilege[ \t]+\d+|role[ \t]+\S+|algorithm-type[ \t]+\S+))*"
        r"[ \t]+(?:password|secret)(?:[ \t]+(?:" + _SECRET_TYPE + r"))?[ \t]+)" + _LINE_CREDENTIAL
    )


def sanitize__CISCO_ENABLE_ACCOUNT_SECRET(*, _SECRET_TYPE, _LINE_CREDENTIAL):
    # `enable [algorithm-type ALG] secret|password [level N] [TYPE] VALUE` (IOS/IOS XE, NX-OS, EOS),
    # also after a prompt (`R1(config)#enable...`) and inside JSON string tokens (verification).
    # A known type stays visible and the next token is the value. Without a known type, a first
    # token followed by another one may be an unknown type word or a value followed by a keyword
    # (ASA `enable password HASH encrypted`): both tokens are hidden. CISCO_ENABLE_SECRET (the
    # 1.0.8 rule) still runs afterwards; the floor of the 1.0.8 chain keeps everything it hid
    # hidden, also what a later rule of that chain took after an anchor in the value (verification).
    return re.compile(
        r"(?im)(?<![^\s#>])(enable[ \t]+(?:algorithm-type[ \t]+\S+[ \t]+)?(?:secret|password)"
        r"(?:[ \t]+level[ \t]+\d+)?(?:[ \t]+(" + _SECRET_TYPE + r"))?[ \t]+)"
        r"(?(2)|(?P<first>" + _LINE_CREDENTIAL + r"[ \t]+(?=\S))?)(?P<last>" + _LINE_CREDENTIAL + ")"
    )


def sanitize___ACCOUNT_SECRETS(AAA_SERVER_KEY, EXOS_ACCOUNT_SECRET, *, _SECRET_TYPE, _LINE_CREDENTIAL):
    syntax = dict(_SECRET_TYPE=_SECRET_TYPE, _LINE_CREDENTIAL=_LINE_CREDENTIAL)
    return (sanitize__CISCO_USER_ACCOUNT_SECRET(**syntax), sanitize__CISCO_ENABLE_ACCOUNT_SECRET(**syntax),
            AAA_SERVER_KEY, EXOS_ACCOUNT_SECRET, sanitize__NXOS_SNMP_COMMUNITY_TABLE)


def sanitize___ACCOUNT_REPLACE(CISCO_ENABLE_ACCOUNT_SECRET):
    return {sanitize__NXOS_SNMP_COMMUNITY_TABLE: sanitize___mask_community_rows,
            CISCO_ENABLE_ACCOUNT_SECRET: lambda match: sanitize___replace_enable(match)}


def sanitize___mask_logged_command(command: str, platform: str) -> str:
    services = _log_services()
    _cisco, _mask_log_values = services.commands(), services.mask_values
    prefix = _cisco._IOS_COMMAND_START.match(command)
    start = prefix.end() if prefix else 0
    body = command[start:]
    body = services.mask_other(body, platform)
    if user := _cisco._LOG_CISCO_SNMP_USER_START.match(body):
        body = body[:user.end()] + _mask_log_values(body[user.end():], _cisco._LOG_CISCO_SNMP_USER)
    return command[:start] + _mask_log_values(body, _cisco._LOG_COMMAND_TRAILING_CREDENTIAL,
                                             _cisco._LOG_CISCO_KEY_WRAP, _cisco._LOG_CISCO_KEY_WRAP_MAC,
                                             _cisco._LOG_CISCO_TRAILING_KEY, _cisco._LOG_COMMAND_CREDENTIAL)


def sanitize__redact_device_log__nxos_audit(match, *, platform, _mask_logged_command, _mask_log_values, _cisco):
    start = match.start("body") - match.start()
    return match[0][:start] + _mask_log_values(_mask_logged_command(match["body"], platform),
                                                _cisco._LOG_NXOS_CREDENTIAL)


def sanitize__redact_device_log(output, platform, *, _mask_logged_command, _mask_log_values):
    if platform == "cisco_nxos":
        _cisco = _log_services().commands()
        nxos_audit = partial(sanitize__redact_device_log__nxos_audit, platform=platform, _cisco=_cisco,
                             _mask_logged_command=_mask_logged_command, _mask_log_values=_mask_log_values)
        output = _cisco._LOG_NXOS_AUDIT.sub(nxos_audit, output)
    return output


def sanitize___snmp_spans(lines, start, end):
    if pager := sanitize___NXOS_SNMP_PAGER_SUFFIX.search(lines, start, end):
        newline = lines.find("\n", end)
        if not lines[end:len(lines) if newline == -1 else newline].strip():
            end = pager.start()
    return end


def sanitize___line_account_edits(text: str, changes, *, _WRAPPED_ACCOUNT_TYPE, _ACCOUNT_VALUE):
    # A decoded string can hold a username command wrapped at any separator.
    # The current line rules handle quoted values and types first.
    if "username" not in text.lower():
        return changes
    occupied = sorted((start, end) for start, end, _ in changes)
    window = 0
    for match in sanitize__CISCO_USER_SECRET.finditer(text):
        start = match.end(1)
        if type_field := _WRAPPED_ACCOUNT_TYPE.match(text, start):
            start = type_field.end()
        credential = _ACCOUNT_VALUE.match(text, start)
        if not credential or _MARKERS_ONLY.fullmatch(credential[0]) or _quoted_marker(credential[0]):
            continue
        end = credential.end()
        while window < len(occupied) and occupied[window][1] <= start:
            window += 1
        if window == len(occupied) or occupied[window][0] >= end:
            changes.append((start, end, "<REDACTED>"))
    return changes


def sanitize___redact_1_0_8(value, *, type7=False):
    if type7:
        return sub(sanitize__CISCO_TYPE7_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(sanitize__CISCO_ENABLE_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    value = sub(sanitize__CISCO_USER_SECRET, lambda match: match.group(1) + "<REDACTED>", value)
    return value


def sanitize___redact_current(value, pattern):
    return sub(pattern, lambda match: match.group(1) + "<REDACTED>", value)


def sanitize___proxy_1_0_8(value, secrets, *, _sanitize_object):
    return _sanitize_object(value, secrets, typed=False)


def sanitize___MOVED_PARTS(_cisco, _cisco_mgmt):
    return {
        _cisco: (
            '_IOS_COMMAND_START', '_LOG_CISCO_KEY_TYPE', '_LOG_CISCO_KEY_WRAP', '_LOG_CISCO_KEY_WRAP_MAC',
            '_LOG_CISCO_SNMP_USER', '_LOG_CISCO_SNMP_USER_START', '_LOG_CISCO_TRAILING_KEY', '_LOG_COMMAND_CREDENTIAL',
            '_LOG_COMMAND_TRAILING_CREDENTIAL', '_LOG_NXOS_AUDIT', '_LOG_NXOS_CREDENTIAL'
        ),
        _cisco_mgmt: (
            'NXOS_SNMP_COMMUNITY_NOTE', '_IOS_MGMT_ADDR', '_IOS_MGMT_DNS', '_IOS_MGMT_HEX_ID',
            '_IOS_MGMT_NAME', '_IOS_MGMT_PAGER', '_IOS_MGMT_PATTERNS', '_IOS_MGMT_REFUSAL', '_IOS_MGMT_REMOTE_HEADER',
            '_IOS_MGMT_REMOTE_ROW', '_IOS_MGMT_REQUIRED', '_IOS_MGMT_ROWS', '_IOS_MGMT_TIME', '_IOS_RADIUS_COUNTER',
            '_NXOS_SNMP_BLOCK_START', '_NXOS_SNMP_KNOWN_HEADER', '_NXOS_SNMP_LABELLED',
            '_NXOS_SNMP_NAME', '_NXOS_SNMP_ROLE_NOTICE', '_NXOS_SNMP_SECTION_HEADING', '_NXOS_SNMP_SECTION_RULE',
            '_NXOS_SNMP_STATUS_LINE', '_NXOS_SNMP_VALUE_LINE', '_NX_G95_AAA_COUNTER', '_NX_G95_AAA_GROUP',
            '_NX_G95_AAA_STATS', '_NX_G95_DATE', '_NX_G95_DNS_HEADER', '_NX_G95_DNS_VRF_HEADER',
            '_NX_G95_DNS_VRF_SERVER', '_NX_G95_HOST_ROW', '_NX_G95_IPS', '_NX_G95_LINE', '_NX_G95_LINES',
            '_NX_G95_NAME', '_NX_G95_PAGER', '_NX_G95_REQUIRED', '_NX_G95_SESSION_COUNT', '_NX_G95_SESSION_HEADER',
            '_NX_G95_SESSION_ROW', '_NX_G95_SNMP_COUNTER', '_NX_G95_SYNTAX',
            '_NX_G95_USERS_HEADER', '_NX_G95_USER_DATE', '_nxos_community_block_known',
            '_nxos_community_block_labelled', '_nxos_dns_addresses', 'nxos_management_output', 'redact_ios_management',
            'redact_nxos_snmp_communities', 'redact_short_nxos_community_values'
        ),
    }


def sanitize___MOVED(_MOVED_PARTS):
    return {name: module for module, names in _MOVED_PARTS.items() for name in names}


def sanitize____getattr__(name, module):
    return getattr(module(), name)
