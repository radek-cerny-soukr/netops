"""Fortinet credential labels, encrypted values and nested SNMP sections."""
import re

# The bare attribute `key` of the Fortinet `set` syntax names a header (automation-action http-headers, FortiADC header
# tables) or a column (FortiADC load-balance profile mysql-sharding); a secret `key` field (TACACS+, NTP, HA) is printed
# ENC and listed by the field policy (netops_core.credential_attributes).
FORTINET_NAME_EXCEPTIONS = frozenset(("key",))
FORTINET_SNMP_SECTION = re.compile(r"(?i)^(?:system snmp|switch-controller snmp-community|"
                                   r"wireless-controller snmp|snmp-community)(?:\s|$)")


def ipsec_rules(_rule):
    return (
        ("ipsec-sa-key", "fortios-sk", _rule(r"^\s*SK_[A-Za-z]{1,4}\s*:")),
        ("ipsec-sa-key", "fortios-key=", _rule(r"(?<![\w-])key=\d*")),
    )


def enc_rule(_rule):
    return ("password-hash", "enc", _rule(r"\bENC\s+"))


def name_exception(name, fortinet=True):
    return fortinet and name.lower() in FORTINET_NAME_EXCEPTIONS


def bare_name(prefix, name):
    return name_exception(name) and re.match(r"^[ \t]*set[ \t]+" + re.escape(name) + r"[ \t]", prefix) is not None


def community_verdict(section, start, verdict):
    if "snmp" in section.lower() and re.fullmatch(r"(?i)[ \t]*set[ \t]+community[ \t]+[\"']?", start):
        return verdict("secret", "snmp-community", "snmp-set-community")
    return None


def snmp_context(name, rule, prefix, section):
    return not (name == "snmp-community" and rule == "snmp-set-community" and "name" in prefix[-12:].lower()
                and "community" not in section.lower())


def snmp_section(name):
    return FORTINET_SNMP_SECTION.match(name) is not None


_FORTINET_BLOCK_LINE = re.compile(r"(?im)^[ \t]*(?:config[ \t]+([^\r\n]+)|end[ \t]*(?=\r?$))")


def enclosing_section(text, line_start, prefix):
    section = ""
    if re.match(r"(?i)^[ \t]*set[ \t]+(?:community|name)[ \t]+", prefix):
        stack = []
        for match in _FORTINET_BLOCK_LINE.finditer(text, 0, line_start):
            if match[1]:
                stack.append(" ".join(match[1].lower().split()))
            elif stack:
                stack.pop()
        section = next((name for name in reversed(stack) if snmp_section(name)), "")
    return section


_ENC_SHAPE = re.compile(r"[\"']?[A-Za-z0-9+/]{12,}={0,2}[\"']?")
_ENC_FREE_TEXT = re.compile(r"(?i)\b(?:description|descr|comments?|alias|name|label|title|text)\s+[\"']ENC\s+$")


def _enc_continued(line_tail: str, value: str, aligned) -> bool:
    """The line goes on after the token that follows ENC (up to an escaped line break or a quote of raw JSON)."""
    if aligned is None:
        return False
    rest = line_tail[len(value):]
    return bool(re.split(r'\\[nrt]|"', rest, maxsplit=1)[0].strip())


def enc_context(rule, stripped, continued, line_tail, value, aligned, prefix, fact_kind):
    """Exclude ENC in prose, addresses and commands with further arguments."""
    return not (rule == "enc" and not _ENC_SHAPE.fullmatch(stripped) and (
            continued or _enc_continued(line_tail, value, aligned)
            or fact_kind(stripped) in ("ipv4", "ipv6") or _ENC_FREE_TEXT.search(prefix)))


_ENC_BEFORE = re.compile(r"\bENC(?:\s|\\[nrt])+\Z")
_ENC_SEPARATED = re.compile(r"\bENC(?:\s|\\[nrt])+")
_RUN_SEPARATOR = re.compile(r"\s|\\[nrt]")
_ENC_SECRET_LABEL = re.compile(r"(?i)(?:pass(?:word|wd|phrase)|secret|key|psk\w*|token|pwd)[\s:=]*\Z")
_ENC_FREE_TEXT_BEFORE = re.compile(r"(?i)\b(?:description|descr|comments?|alias|name|label|title|text)[ \t]+[\"']\Z")


def enc_word(text: str, start: int, line_start: int, line_end: int, fact_kind) -> bool:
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
    return (bool(rest.strip()) or free_text_enc(text, line_start, before.start())
            or fact_kind(value) in ("ipv4", "ipv6"))


def free_text_enc(text: str, line_start: int, enc_start: int) -> bool:
    return _ENC_FREE_TEXT_BEFORE.search(text, line_start, enc_start) is not None


def follows_plain_enc(text, start, line_start, line_end, fact_kind):
    enc = None
    for enc in _ENC_SEPARATED.finditer(text, line_start, start):
        pass
    return (enc is not None and not _RUN_SEPARATOR.search(text, enc.end(), start)
            and enc_word(text, enc.end(), line_start, line_end, fact_kind))
