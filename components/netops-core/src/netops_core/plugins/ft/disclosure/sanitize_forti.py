"""FortiOS/FortiADC: credentials in logs and IPsec key material (moved from sanitize)."""

from __future__ import annotations

import ipaddress
import re

from netops_core.host import HelperSanitize


# A proxy value ends at a backslash, including the start of an escaped JSON newline.
PROXY_ENC = re.compile(r"\bENC\s+[^\s\\]+")
SNMP_CANDIDATE = (
    r"config[ \t]+(?:system[ \t]+snmp[ \t]+(?:community|user)"
    r"|switch-controller[ \t]+snmp-community|wireless-controller[ \t]+snmp|snmp-community)\b"
    r"|set[ \t]+community[ \t]+"
)


class LogPatterns:
    """Fortinet patterns using the log syntax supplied by the operation host."""

    def __init__(self, sanitize: HelperSanitize):
        _LOG_QUOTED = sanitize.LOG_QUOTED
        _LOG_VALUE = sanitize.LOG_VALUE
        _LOG_CLI_VALUE = sanitize.LOG_CLI_VALUE

        # FortiADC includes quoted fields as well as a header block embedded in a log message.
        _ADC_AUTH_SCHEME = (
            r"(?:Basic|Bearer|Digest|OAuth|Negotiate|NTLM|AWS4-HMAC-SHA256|HOBA|Mutual|"
            r"SCRAM-SHA-1|SCRAM-SHA-256|Token)[ \t]+"
        )
        _ADC_AUTH_TOKEN = rf"""(?:{_LOG_QUOTED}|[^\s"']+)"""
        _ADC_AUTH_HEADER = r"""(?:Proxy-)?Authorization["']?[ \t]*:[ \t]*"""
        _ADC_COOKIE_PAIR_VALUE = rf"""(?:={_LOG_QUOTED}|=[^\s;"']*)?"""
        self._LOG_ADC_HTTP_FIELD = re.compile(
            rf"""(?i)(?<![\w-])(?:http_)?(?:Set-Cookie|Cookie)["']?[ \t]*=[ \t]*"""
            rf"""(?!(?:none|unknown)(?:[ \t]|$))(?P<cookie_pairs>[^\s"';=]+{_ADC_COOKIE_PAIR_VALUE}"""
            rf"""(?:[ \t]*;[ \t]*[\w.-]+{_ADC_COOKIE_PAIR_VALUE})*)"""
            rf"""|(?<![\w-])(?:http_)?(?:Proxy-)?Authorization["']?[ \t]*=[ \t]*"""
            rf"""(?!(?:none|unknown)(?:[ \t]|$))(?:{_ADC_AUTH_SCHEME})?(?P<value>{_ADC_AUTH_TOKEN})"""
            rf"""|(?<![\w-])(?:http_)?(?:Set-Cookie|Cookie)["']?[ \t]*=[ \t]*(?P<quoted_cookie>{_LOG_QUOTED})"""
            rf"""|(?:[?&]|(?<![\w-])http_qry=["']?)(?:api_key|signature)=(?P<query_value>[^&#\s"'<>]+)"""
        )
        self._LOG_ADC_HTTP_HEADER = re.compile(
            rf"""(?im)(?<![\w-])(?:(?:Set-Cookie|Cookie)["']?[ \t]*:[ \t]*|{_ADC_AUTH_HEADER}{_ADC_AUTH_SCHEME})"""
            rf"""(?P<value>{_LOG_QUOTED}|(?:[^\r\n"']|(?<==){_LOG_QUOTED})+?"""
            rf"""(?=[ \t]+[\w-]+:[ \t]|(?<![;, \t])[ \t]+[a-z][\w-]*=|(?<!=)["']|[ \t]*$))"""
            rf"""|(?<![\w-]){_ADC_AUTH_HEADER}(?P<auth_token>{_ADC_AUTH_TOKEN})"""
        )


        _LOG_FORTINET_SET_FIELDS = r"(?:password|passwd|passphrase|psksecret|auth-pwd|priv-pwd|key|ppk-secret|secret)"
        self._LOG_FORTINET_SET = re.compile(
            rf"""(?im)(?:^|\bcommand[ \t]+(?:parse[ \t]+error[ \t]+before[ \t]+['"]|['"]))"""
            rf"[ \t]*set[ \t]+{_LOG_FORTINET_SET_FIELDS}"
            rf"[ \t]+(?:ENC[ \t]+)?(?P<value>{_LOG_VALUE})"
        )
        self._LOG_FORTINET_QUOTED_SET = re.compile(
            rf'''(?im)>>>[ \t]+"set"[ \t]+"{_LOG_FORTINET_SET_FIELDS}"'''
            rf'''[ \t]+(?:"ENC"[ \t]+)?(?P<value>{_LOG_QUOTED})'''
        )

        _OPERATIONAL_FIELDS = (
            r"(?:password|passwd|passphrase|psk(?:secret)?|auth-pwd|priv-pwd|key|secret|community|"
            r"token|(?:api|access|refresh)[-_]token|api[-_]key|private-key|pre-?shared-key|pin|puk)"
        )
        self._OPERATIONAL_SETTING = re.compile(
            rf"(?im)^[ \t]*(?:set[ \t]+(?:{_OPERATIONAL_FIELDS}|[\w-]+(?=[ \t]+ENC[ \t]+))[ \t]+|(?=ENC[ \t]+))"
            rf"(?:ENC[ \t]+)?(?!ENC[ \t]*$)(?P<value>{_LOG_CLI_VALUE})"
        )
        self._OPERATIONAL_FIELD = re.compile(
            rf"(?im)^[ \t]*{_OPERATIONAL_FIELDS}[ \t]*[:=][ \t]*(?:ENC[ \t]+)?"
            r"(?!ENC[ \t]*$)(?P<value>[^\r\n]*?\S)(?=[ \t]*$)"
        )


def redact_operational_credentials(text: str, *, sanitize: HelperSanitize) -> str:
    """Keep the field and the ENC marker around credential values in Fortinet output."""
    patterns = LogPatterns(sanitize)
    return sanitize.mask_log_values(text.replace("\r\n", "\n").replace("\r", "\n"),
                                   patterns._OPERATIONAL_SETTING, patterns._OPERATIONAL_FIELD)


# ipsec status: FortiOS IPsec detail reads print live key material even to a read-only account (measured on a
# FortiGate-60F 7.6.8 build3744): `diagnose vpn ike gateway list` the IKE SA keys (`SK_ei: <hex>-<hex>-<hex>-<hex>`),
# `diagnose vpn tunnel list` the ESP keys (`esp=aes key=32 <hex>`, `ah=sha256 key=32 <hex>`) and
# `get vpn ipsec tunnel details` (`enc:  aes-cb  <hex>`, `auth: sha256  <hex>`). The value after the label is
# withheld whole. For unknown labels the fallback only accepts a standalone, unseparated hex value of at least
# 32 digits. SPIs (8 hex digits), IKE cookies (16), IP addresses and delimited fingerprints stay visible.
_FORTIOS_SK_KEY = re.compile(r"(?im)^([ \t]*SK_[A-Za-z]{1,4}[ \t]*:[ \t]*)[^\r\n]*")
_FORTIOS_SA_KEY = re.compile(r"(?i)(\bkey=\d*[ \t]*)[0-9A-Fa-f][^\r\n]*")
_FORTIOS_SA_ALG_KEY = re.compile(r"(?im)^([ \t]*(?:enc|auth)[ \t]*:[ \t]+[A-Za-z0-9_-]+[ \t]+)[0-9A-Fa-f][^\r\n]*")
_FORTIOS_LABELED_KEY = re.compile(
    r"(?im)((?<![\w.-])(?:enc[ \t]+key|auth[ \t]+key|ppk-secret|psksecret|psk)[ \t]*[:=][ \t]*"
    r"|^[ \t]*(?:set[ \t]+)?(?:ppk-secret|psksecret|psk)[ \t]+(?![ \t]*[:=]))[^\r\n]*"
)
_LONG_HEX = re.compile(r"(?i)(?<![\w.-])(?<!SHA256:)[0-9a-f]{32,}(?![\w.-])")


# FortiOS queries whose output passes redact_fortios_ipsec_keys right after the device read.
FORTIOS_IPSEC_KEY_QUERIES = frozenset({"ike_gateway_detail", "ipsec_tunnel_detail"})


def _redact_unlabeled_hex(match: re.Match[str]) -> str:
    value = match[0]
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return "<REDACTED>"
    return value


def redact_fortios_ipsec_keys(text: str) -> str:
    """Withhold IKE/IPsec key material of FortiOS IPsec detail output before hashing, paging or parsing."""
    text = _FORTIOS_LABELED_KEY.sub(r"\g<1><REDACTED>", text)
    text = _FORTIOS_SK_KEY.sub(r"\g<1><REDACTED>", text)
    text = _FORTIOS_SA_KEY.sub(r"\g<1><REDACTED>", text)
    text = _FORTIOS_SA_ALG_KEY.sub(r"\g<1><REDACTED>", text)
    return _LONG_HEX.sub(_redact_unlabeled_hex, text)
