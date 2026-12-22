"""Secret syntax of Cisco IOS and IOS XE, Cisco NX-OS and Arista EOS (docs/security/secret-classes.md).

One rule set for every path that returns text of these platforms: the configuration captures
(``config_read``, ``config_diff``, ``config_backup``), logged commands and the public texts of the Admin
save previews. Every line is returned as the device printed it; only the *value* of a secret class is
replaced by ``REDACTED``. The keyword, the type or algorithm, a key id, a key-chain name, an address and
the rest of the line stay: ``snmp-server community <REDACTED> RO 10``,
``ntp authentication-key 1 md5 <REDACTED> 7``.

The rules are derived from ``netops_core.secret_classes`` (syntax of the classes on ``ios``, ``nxos`` and
``eos``) and from the review of the removal plan:

* positional SNMP communities (``snmp-server host <address> [vrf V] [traps|informs] [version 1|2c] <c>``);
  the user of a version 3 host is not a secret; the ``Community name|Index|SecurityName:`` labels of
  ``show snmp community`` are masked the same way;
* the SNMPv3 key is the token after the algorithm, however many algorithm tokens there are
  (``priv aes 256 <key>``, NX-OS ``priv aes-128 <key>``, IOS XE ``auth sha-2 256 <key>``, a ``priv <key>``
  without an algorithm);
* MACsec: the CAK of NX-OS ``key-octet-string [0|7] <cak> cryptographic-algorithm A`` and of EOS
  ``mac security`` / ``profile P`` / ``key <ckn> [0|7] <cak>``; the CKN stays;
* IS-IS of EOS (``isis authentication key [0|7] <key> [level-N]``, ``authentication key …`` under
  ``router isis``), the IKEv2 profile key (``authentication remote|local pre-share key [0|6] <psk>``) and
  the IPsec keys of OSPFv3 (``… authentication|encryption ipsec spi N md5|sha1|esp … <key>``) and of a
  manual crypto map (``set session-key inbound|outbound ah|esp SPI [cipher] <key> [authenticator <key>]``);
  the SPI, the algorithms and the key sizes stay;
* the value of a last argument runs to the end of the command on IOS and IOS XE, which accept spaces
  there (``username U secret 9 <value>``, ``key-string 7 <value>``); NX-OS and EOS take one token or one
  quoted string;
* compound keywords (``*-password``, ``*-key``, ``*psk*``, ``*-secret``) are a fallback used only on a
  line that no dialect rule matched, with explicit exceptions: ``key chain``, ``keychain``,
  ``key-chain``, a bare ``key 1`` (key id), ``key-id``, ``public-key``, ``ssh-key``, ``*rekey``,
  ``trusted-key``, ``crypto key generate rsa modulus N``, ``authentication md5``/``message-digest``,
  ``hmac sha2-256``, ``encrypted`` as a flag and BGP communities and route targets (the word
  ``community`` is a secret label only in ``snmp-server`` statements); a quoted command inside a statement
  (EEM ``action 1.0 cli command "..."``) is read with the same rules.

Everywhere, also in free text (banners, descriptions, remarks and comments, which are otherwise returned
unchanged), the known secrets of the target, crypt hashes (``$1$`` ``$5$`` ``$6$`` ``$8$`` ``$9$`` …),
the password of URL userinfo and PEM private-key bodies are masked. A PEM private key that spans lines is
a block: its body lines are masked up to the ``-----END`` line. Certificates and public keys are not
secrets (``crypto pki certificate chain`` bodies and ``crypto key pubkey-chain`` ``key-string`` blocks up
to ``quit``): they are copied unchanged and no command rule reads their lines.
"""
from __future__ import annotations

import re

REDACTED = '<REDACTED>'
DIALECTS = ('ios', 'nxos', 'eos')

# One value: a quoted string (an unterminated one runs to the end of the line) or one token.
_V = r'(?P<v>"(?:[^"\\]|\\.)*"?|\S+)'
# An optional storage type of the value: 0 clear, 3/5/6/7/8/9 encrypted or hashed, EOS 8a.
_T = r'(?:\s+(?:[0-9]|8a))?'
_TOKEN = re.compile(r'\S+')
# A quoted command inside a statement (EEM ``action 1.0 cli command "..."``, aliases): its secret values are
# masked by the same rules.
_QUOTED = re.compile(r'"([^"]+)"?')


def _r(pattern):
    return re.compile(pattern, re.I)


# Statements that name keys but hold none (secret_classes.NOT_SECRET): nothing on them is masked.
_EXCEPTION = _r(r'(?:crypto\s+key|ssh\s+key|ip\s+ssh|ntp\s+trusted-key)\b')
_NO = _r(r'no\s+')
# Free text: returned unchanged except for the masks that apply everywhere.
_FREE_TEXT = _r(r'(?:!|description\b|remark\b|snmp-server\s+(?:location|contact)\b)')

# (label, pattern over the statement, extent). The extent of the value: 'token' (one token or quoted
# string), 'rest' (to the end of the command) or 'rest-ios' (to the end on IOS / IOS XE, a token else).
# The first rule that matches a statement decides it; the fallback runs only when none does.
_RULES = (
    ('enable', _r(r'^enable\s+(?:algorithm-type\s+\S+\s+)?(?:secret|password)(?:\s+level\s+\d+)?'
                  r'(?:\s+(?:[0-9]|sha512))?\s+' + _V), 'rest-ios'),
    ('username', _r(r'^username\s+\S+\s+(?:\S+\s+)*?(?:secret|password)(?:\s+(?:[0-9]|sha512))?\s+' + _V),
     'rest-ios'),
    ('snmp-community', _r(r'^snmp-server\s+community\s+' + _V), 'token'),
    ('snmp-community-label', _r(r'^community\s+(?:name|index|securityname)\s*:\s*' + _V), 'token'),
    ('snmp-host', _r(r'^snmp-server\s+host\s+\S+(?:\s+(?:vrf\s+\S+|informs|traps|version\s+(?:1|2c|v2c)))*\s+' + _V),
     'token'),
    ('aaa-server-key', _r(r'^(?:tacacs|radius)-server\b(?:.*?\s)?key' + _T + r'\s+' + _V), 'rest-ios'),
    ('server-private', _r(r'^server-private\s(?:.*?\s)?key' + _T + r'\s+' + _V), 'rest-ios'),
    ('server-key', _r(r'(?:^|\s)server-key' + _T + r'\s+' + _V), 'rest-ios'),
    ('config-key', _r(r'^key\s+config-key\s+password-encrypt\s+' + _V), 'rest'),
    # EOS ``mac security`` / ``profile P`` / ``key <ckn> [0|7|8a] <cak>``: the CKN is an identifier, the CAK the value.
    ('macsec-key', _r(r'^key\s+[0-9a-f]+\s+(?:[0-9]|8a)\s+' + _V), 'token'),
    ('key', _r(r'^(?:pac\s+)?key\s+(?!chain\b|config-key\b)(?:(?P<t>[0-9]|8a)\s+(?=\S))?' + _V), 'rest-ios'),
    ('fhrp-md5', _r(r'(?:^|\s)authentication\s+(?:ietf-)?md5\s+key-string' + _T + r'\s+' + _V), 'token'),
    ('fhrp-text', _r(r'(?:^|\s)authentication\s+text' + _T + r'\s+' + _V), 'token'),
    ('key-string', _r(r'(?:^|\s)key-string' + _T + r'\s+' + _V), 'rest-ios'),
    # NX-OS ``key chain KC macsec`` / ``key 1000`` / ``key-octet-string [0|7] <cak> cryptographic-algorithm A``.
    ('key-octet-string', _r(r'(?:^|\s)key-octet-string' + _T + r'\s+' + _V), 'token'),
    # EOS IS-IS: ``isis authentication [key-id N algorithm A [rfc-5310]] key [0|7|8a] <key> [level-N]`` on an
    # interface, ``authentication … key …`` under ``router isis``.
    ('isis-key', _r(r'(?:^|\s)(?:isis\s+)?authentication\s+(?:key-id\s+\d+\s+algorithm\s+\S+\s+(?:rfc-5310\s+)?)?'
                    r'key' + _T + r'\s+' + _V), 'token'),
    # IKEv2 profile: ``authentication local|remote pre-share key [0|6] <psk>``.
    ('ikev2-psk', _r(r'(?:^|\s)authentication\s+(?:local|remote)\s+pre-share\s+key' + _T + r'\s+' + _V), 'rest-ios'),
    ('fhrp', _r(r'^(?:standby|vrrp|glbp)(?:\s+\d+)?\s+authentication\s+(?!(?:text|(?:ietf-)?md5|key-chain)\b)' + _V),
     'token'),
    ('ntp-key', _r(r'^ntp\s+authentication-key\s+\d+\s+\S+(?:\s+(?:[0-9]|8a)(?=\s))?\s+' + _V), 'token'),
    ('msdp-password', _r(r'(?:^|\s)msdp\s+password\s+peer\s+\S+' + _T + r'\s+' + _V), 'rest-ios'),
    ('authentication-key', _r(r'(?:^|\s)authentication-key' + _T + r'\s+' + _V), 'rest-ios'),
    ('message-digest-key', _r(r'(?:^|\s)message-digest-key\s+\d+\s+md5' + _T + r'\s+' + _V), 'rest-ios'),
    ('neighbor-password', _r(r'(?:^|\s)neighbor\s+\S+\s+password' + _T + r'\s+' + _V), 'rest-ios'),
    ('password', _r(r'^password' + _T + r'\s+' + _V), 'rest-ios'),
    ('nhrp', _r(r'(?:^|\s)nhrp\s+authentication\s+' + _V), 'token'),
    ('isakmp-key', _r(r'^crypto\s+isakmp\s+key(?:\s+[06])?\s+' + _V), 'token'),
    ('psk-address', _r(r'(?:^|\s)pre-shared-key\s+address\s(?:.*?\s)?key\s+' + _V), 'rest-ios'),
    ('psk', _r(r'(?:^|\s)pre-shared-key\s+(?:(?:local|remote)\s+)?(?:[06]\s+)?' + _V), 'rest-ios'),
    ('wpa-psk', _r(r'(?:^|\s)(?:wpa-psk|set-key)\s+(?:ascii|hex)' + _T + r'\s+' + _V), 'rest-ios'),
    ('isis-password', _r(r'(?:^|\s)isis\s+password' + _T + r'\s+' + _V), 'token'),
    ('area-password', _r(r'^(?:area|domain)-password' + _T + r'\s+' + _V), 'token'),
    ('token', _r(r'^token\s+' + _V), 'rest'),
    ('cvauth-key', _r(r'-cvauth=key,(?P<v>[^\s,]+)'), 'token'),
)

# SNMPv3: the value follows the algorithm, with any number of algorithm tokens (review A2).
_SNMP_USER = _r(r'^snmp-server\s+user\s')
_SNMP_KEYS = (
    _r(r'(?:^|\s)auth\s+(?:md5|sha(?:-?(?:1|224|256|384|512))?|sha-2\s+(?:256|384|512))\s+' + _V),
    _r(r'(?:^|\s)priv\s+(?:(?:3des|des(?:56)?|aes(?:-?(?:128|192|256))?)(?:\s+(?:128|192|256))?\s+)?' + _V),
)
# IPsec keys of OSPFv3 (``ipv6 ospf|ospfv3 authentication|encryption ipsec spi N …``, ``area A authentication
# ipsec spi N …``) and of a manual crypto map (``set session-key inbound|outbound ah|esp SPI [cipher] <key>
# [authenticator <key>]``): every token after the SPI that is not an algorithm, a key size or a key type is a key.
_IPSEC_KEYS = _r(r'(?:(?:^|\s)(?:authentication|encryption)\s+ipsec\s+spi|^set\s+session-key\s+(?:inbound|outbound)'
                 r'\s+(?:ah|esp))\s+\S+(?=\s)')
_IPSEC_WORDS = frozenset(('md5', 'sha1', 'sha', 'esp', 'ah', 'des', '3des', 'aes-cbc', 'null', 'cipher', 'authenticator'))
_IPSEC_SIZES = frozenset(('128', '192', '256'))
_SNMP_HOST_WORDS = frozenset(('use-vrf', 'source-interface', 'filter-vrf', 'udp-port', 'version', 'vrf',
                              'informs', 'traps'))
# Words after `password` that configure passwords instead of holding one.
_SETTINGS = frozenset((
    'encryption', 'encryption-key', 'strength-check', 'secure-mode', 'hash', 'complexity', 'policy', 'minimum',
    'min-length', 'max-length', 'length', 'lifetime', 'warntime', 'gracetime', 'expire', 'expiry', 'history',
    'lockout', 'aging', 'restriction', 'prompt', 'recovery', 'retry', 'change', 'reuse', 'rules', 'options',
    'required', 'constraints', 'attempts', 'max-attempts', 'reset'))

# Fallback: a secret label, then optional type/format tokens, then the value.
_SECRET_WORDS = frozenset(('password', 'passwd', 'secret', 'passphrase', 'key-string', 'psk', 'token',
                           'pre-shared-key', 'shared-secret', 'authentication-key'))
_SECRET_SUFFIXES = ('-password', '-passwd', '-secret', '-key', '-psk', '-passphrase', '-token')
_NOT_SECRET = frozenset(('public-key', 'ssh-key', 'host-key', 'hostkey', 'trusted-key', 'named-key',
                         'addressed-key', 'key-chain', 'keychain', 'key-id', 'rekey', 'gtk-rekey', 'ptk-rekey'))
_FORMAT_WORDS = frozenset(('encrypted', 'unencrypted', 'hidden', 'md5', 'sha', 'sha1', 'sha-1', 'sha256', 'sha-256',
                           'sha384', 'sha512', 'sha-512', 'scrypt', 'pbkdf2', 'ascii', 'hex', 'text', 'plain',
                           'cleartext', 'clear'))
_WORD = re.compile(r'[a-z][a-z0-9_-]*')
_TYPE = re.compile(r'[0-9]|8a')
_DIGITS = re.compile(r'[0-9]+')

# Masks that apply to every line, free text included.
_CRYPT_HASH = re.compile(r'(?<![\w$])\$(?:1|2[abxy]?|5|6|7|8|9|y|gy|sha1|md5|argon2(?:i|d|id))\$[^\s"\']*')
_URL_PASSWORD = _r(r'\b[a-z][a-z0-9+.-]*://[^/\s:@"\']*:(?P<v>[^@\s/"\']+)@')
_PEM_PRIVATE = re.compile(r'-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----')
_PEM_END = '-----END'
# Public multi-line data of IOS: certificate bodies and pubkey-chain key-strings, indented, up to their `quit`.
_PUBLIC_BLOCK = _r(r'(?:certificate(?:\s+(?:self-signed|ca))?\s+[0-9A-Fa-f]{1,40}|key-string)\s*')
_QUIT = _r(r'quit\s*')


def _word(match):
    text = match.group().strip('"').lower()
    return text if _WORD.fullmatch(text) else None


def _secret_word(word):
    return word is not None and word not in _NOT_SECRET and (word in _SECRET_WORDS or word.endswith(_SECRET_SUFFIXES))


def _extent(statement, match, extent, dialect):
    start, end = match.span('v')
    if extent == 'rest' or (extent == 'rest-ios' and dialect == 'ios'):
        end = len(statement.rstrip())
    return start, end


def _ipsec_spans(statement, start):
    spans, previous = [], ''
    for match in _TOKEN.finditer(statement, start):
        word = match.group().lower()
        if not (word in _IPSEC_WORDS or word in ('0', '7') or (previous == 'aes-cbc' and word in _IPSEC_SIZES)):
            spans.append(match.span())
        previous = word
    return spans


def _rule_spans(statement, dialect):
    """(spans, matched): the value spans of the first dialect rule that decides ``statement``."""
    if _EXCEPTION.match(statement):
        return [], True
    if _SNMP_USER.match(statement):
        return [match.span('v') for pattern in _SNMP_KEYS for match in pattern.finditer(statement)], True
    ipsec = _IPSEC_KEYS.search(statement)
    if ipsec is not None:
        return _ipsec_spans(statement, ipsec.end()), True
    for label, pattern, extent in _RULES:
        match = pattern.search(statement)
        if match is None:
            continue
        value = match.group('v')
        if label == 'snmp-host' and value.lower() in _SNMP_HOST_WORDS:
            return [], True
        if label == 'password' and value.lower() in _SETTINGS:
            return [], True
        if label == 'macsec-key' and dialect == 'ios':
            continue  # IOS has no such statement; its `key` rule masks the rest of the line
        if label == 'psk' and value.lower() == 'key-chain':
            return [], True  # MACsec `mka pre-shared-key key-chain NAME`
        if (label == 'key' and match.group('t') is None and _DIGITS.fullmatch(value)
                and not statement[match.end():].strip()):
            return [], True  # `key 1`: a key id of a key chain
        return [_extent(statement, match, extent, dialect)], True
    return [], False


def _fallback_spans(statement, marker):
    tokens = list(_TOKEN.finditer(statement))
    spans, index = [], 0
    while index < len(tokens):
        word = _word(tokens[index])
        if not _secret_word(word):
            index += 1
            continue
        following = index + 1
        if following < len(tokens) and _word(tokens[following]) in _SETTINGS:
            index = following + 1
            continue
        while following < len(tokens):
            text = tokens[following].group()
            if _TYPE.fullmatch(text) or _word(tokens[following]) in _FORMAT_WORDS:
                following += 1
            elif text.lower() == 'level' and following + 1 < len(tokens):
                following += 2
            else:
                break
        if (following < len(tokens) and not _secret_word(_word(tokens[following]))
                and tokens[following].group() != marker):
            start, end = tokens[following].span()
            value = tokens[following].group()
            if value.startswith('"') and (len(value) == 1 or not value.endswith('"')):
                close = statement.find('"', start + 1)
                end = len(statement.rstrip()) if close < 0 else close + 1  # a quoted value with spaces
                while following + 1 < len(tokens) and tokens[following + 1].start() < end:
                    following += 1
            spans.append((start, end))
            index = following + 1
        else:
            index = max(following, index + 1)
    return spans


def command_spans(statement, dialect):
    """Value spans of one statement without indentation and without a leading ``no``."""
    if dialect not in DIALECTS:
        raise ValueError('unknown Cisco dialect')
    spans, matched = _rule_spans(statement, dialect)
    if not matched:
        spans = _fallback_spans(statement, REDACTED)
    for quoted in _QUOTED.finditer(statement):
        inner = quoted.group(1)
        offset = quoted.start(1) + len(inner) - len(inner.lstrip())
        inner = inner.strip()
        if ' ' in inner:
            inner_spans, inner_matched = _rule_spans(inner, dialect)
            if not inner_matched:
                inner_spans = _fallback_spans(inner, REDACTED)
            spans += [(offset + start, offset + end) for start, end in inner_spans]
    return spans


def text_spans(text):
    """Spans that are masked in every line: crypt hashes, URL passwords and inline PEM private keys."""
    spans = [match.span() for match in _CRYPT_HASH.finditer(text)]
    spans += [match.span('v') for match in _URL_PASSWORD.finditer(text)]
    for match in _PEM_PRIVATE.finditer(text):
        end = text.find(_PEM_END, match.end())
        stop = len(text.rstrip()) if end < 0 else len(text[:end].rstrip())
        start = match.end() + (len(text[match.end():]) - len(text[match.end():].lstrip()))
        if stop > start:
            spans.append((start, stop))
    return spans


def known_spans(text, secrets):
    """Every occurrence of a known secret of the target (inventory, vault, session)."""
    spans = []
    for secret in secrets:
        if not secret:
            continue
        start = text.find(secret)
        while start >= 0:
            spans.append((start, start + len(secret)))
            start = text.find(secret, start + 1)
    return spans


def apply(text, spans, marker=REDACTED):
    """``text`` with each union of overlapping spans replaced by ``marker``; (text, number of masks)."""
    merged = []
    for start, end in sorted(span for span in spans if span[1] > span[0]):
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    if not merged:
        return text, 0
    parts, position = [], 0
    for start, end in merged:
        parts += [text[position:start], marker]
        position = end
    parts.append(text[position:])
    return ''.join(parts), len(merged)


class Masker:
    """Masks the lines of one text of a dialect in order (multi-line PEM and public blocks carry over).

    ``command(line)`` treats the line as a configuration statement or a logged command, ``text(line)`` as
    free text (banner, here-document, quoted continuation). Both return ``(masked line, number of masks)``.
    """

    def __init__(self, dialect, secrets=(), *, marker=REDACTED):
        if dialect not in DIALECTS:
            raise ValueError('unknown Cisco dialect')
        self.dialect, self.marker = dialect, marker
        self.secrets = tuple(sorted({value for value in secrets if value}, key=len, reverse=True))
        self.private = False   # inside the body of a PEM private key
        self.public = False    # inside a certificate or public key-string body (up to `quit`)

    @property
    def open(self):
        """True while a PEM private key is open (its end has not been seen)."""
        return self.private

    def _private_body(self, line):
        end = line.find(_PEM_END)
        if end >= 0:
            self.private = False
        body = line if end < 0 else line[:end]
        start = len(body) - len(body.lstrip())
        stop = len(body.rstrip())
        spans = [(start, stop)] if stop > start else []
        return apply(line, spans + known_spans(line, self.secrets), self.marker)

    def _always(self, line):
        spans = text_spans(line) + known_spans(line, self.secrets)
        for match in _PEM_PRIVATE.finditer(line):
            if line.find(_PEM_END, match.end()) < 0:
                self.private = True
        return spans

    def text(self, line):
        if self.private:
            return self._private_body(line)
        return apply(line, self._always(line), self.marker)

    def command(self, line):
        if self.private:
            return self._private_body(line)
        body = line.lstrip(' \t')
        offset = len(line) - len(body)
        spans = self._always(line)
        if self.public and offset:
            if _QUIT.fullmatch(body):
                self.public = False
            return apply(line, spans, self.marker)
        self.public = False  # an unindented line always ends a public block
        if not body or _FREE_TEXT.match(body):
            return apply(line, spans, self.marker)
        if offset and self.dialect == 'ios' and _PUBLIC_BLOCK.fullmatch(body):
            self.public = True
            return apply(line, spans, self.marker)
        negation = _NO.match(body)
        if negation:
            offset += negation.end()
            body = body[negation.end():]
        spans += [(offset + start, offset + end) for start, end in command_spans(body, self.dialect)]
        return apply(line, spans, self.marker)


def mask_command(line, dialect, secrets=(), *, marker=REDACTED):
    """Mask the secret values of one configuration statement or logged command; (line, masks)."""
    return Masker(dialect, secrets, marker=marker).command(line)


def mask_text(line, secrets=(), *, marker=REDACTED):
    """Mask known secrets, crypt hashes, URL passwords and PEM private keys in free text; (line, masks)."""
    return Masker('ios', secrets, marker=marker).text(line)
