"""Junos secret syntax: which values of a Junos statement are secrets (secret classes, platform ``junos``).

The rules follow ``netops_core.secret_classes`` (syntax of the platform ``junos``) and the review points on
positional SNMP communities, SNMPv3 keys after the algorithm, values up to the end of the statement and compound
keywords with explicit exceptions.  Only the VALUE of a secret is replaced by ``MASK``; the keyword, the algorithm,
the key id, the key-chain name and the rest of the line stay.  Everything that is not a secret value (addresses,
interfaces, VLANs, routing instances, policies, BGP communities, descriptions, banners and comments) is copied
unchanged.

One statement (``mask_line``) is a ``display set`` line, a line of the hierarchical form (``show | compare``,
``show configuration``), a logged command or a line of an Admin text.  ``Masker`` keeps the state between lines
for a quoted value that spans lines (a PEM key) and for a bare PEM block; ``mask_text`` masks a whole text and
follows the hierarchy of the braces and ``[edit ...]`` headers for the SNMP context.

| syntax | masked |
|---|---|
| ``encrypted-password "v"``, ``simple-password v``, ``authentication-password v``, ``privacy-password v``, ``privacy-key v``, ``plain-text-password-value v``, ``passphrase v`` | ``v`` |
| ``authentication-key v`` (protocols, VRRP, SNMPv3 USM), ``hello-authentication-key v`` | ``v``; ``authentication-key <id> [type <alg>] value v`` masks only ``v`` |
| ``md5 <id> key v`` (OSPF); ``key <id>`` alone is an id, ``key-chain``/``authentication-key-chain`` a name | ``v`` |
| ``secret v`` (RADIUS, TACACS+, key-chain key), ``shared-secret``, ``chap-secret``, ``pap-password`` | ``v`` |
| ``pre-shared-key ascii-text\\|hexadecimal v``; ``pre-shared-key [ckn <name>] cak v`` (MACsec) | ``v`` (the CKN stays) |
| ``community v`` under ``snmp`` (also ``set snmp community v``, ``community v {``), ``trap-group v``, ``community-name v`` | ``v``; a BGP community (``policy-options``, ``from``/``then community``, ``members``) stays |
| ``## SECRET-DATA`` | the value before the annotation |
| ``$1$ $5$ $6$ $9$ ...`` hashes | the hash, also inside descriptions |
| PEM (``"-----BEGIN ...``, one or more lines) and ``load-key-file v`` | the key text, the file reference |
| a compound secret keyword of Junos: ``default-chap-secret``, ``default-pap-password``, ``local-password``, ``challenge-password`` | the next value; other words ending in ``-key``, ``-secret`` or ``-password`` (``enhanced-hash-key``, ``hash-key``, a prefix list ``api-key``) are statements or names and stay |
| known secrets of the target (inventory, vault) | every occurrence |

A ``password`` followed by a setting (``password format sha512``, ``password minimum-length 8``) and the words of a
``[ ... ]`` list (``authentication-order [ radius password ]``) are not keywords.  A statement whose hierarchy is
unknown (a lone ``community v {`` line) masks the community unless the statement is a BGP community.
"""

import re

MASK = '<REDACTED>'

_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*(")?|[;{}\[\]]|[^\s;{}\[\]"]+')
_INTEGER = re.compile(r'[0-9]{1,10}')
_VERBS = frozenset(('set', 'delete', 'deactivate', 'activate', 'protect', 'unprotect', 'annotate', 'insert', 'edit',
                    'rename', 'copy', 'replace'))
# Top-level statements: a statement path that starts with one of them is absolute (its SNMP context is known).
_TOP_LEVEL = frozenset((
    'access', 'access-profile', 'accounting-options', 'applications', 'bridge-domains', 'chassis', 'class-of-service',
    'dynamic-profiles', 'ethernet-switching-options', 'event-options', 'fabric', 'firewall', 'forwarding-options',
    'groups', 'interfaces', 'jsrc', 'logical-systems', 'multi-chassis', 'multicast-snooping-options', 'poe',
    'policy-options', 'protocols', 'routing-instances', 'routing-options', 'schedulers', 'security', 'services',
    'smtp', 'snmp', 'switch-options', 'system', 'tenants', 'version', 'virtual-chassis', 'vlans', 'vmhost', 'wlan',
    'apply-groups'))
# The next value is the secret.
_DIRECT = frozenset((
    'encrypted-password', 'simple-password', 'authentication-password', 'privacy-password', 'privacy-key',
    'plain-text-password-value', 'hello-authentication-key', 'secret', 'shared-secret', 'chap-secret', 'pap-password',
    'cak', 'load-key-file', 'passphrase', 'trap-group', 'community-name'))
_PRE_SHARED_FORMAT = frozenset(('ascii-text', 'hexadecimal'))
_ALGORITHM = re.compile(r'(?:md5|sha[0-9a-z-]*|hmac[0-9a-z-]*|aes[0-9a-z-]*)')
# Compound secret keywords of Junos outside _DIRECT (a closed list: a suffix such as -key also ends statements like
# forwarding-options enhanced-hash-key and object names such as a prefix-list api-key, which are not secrets).
_COMPOUND = frozenset(('default-chap-secret', 'default-pap-password', 'local-password', 'challenge-password'))
# A setting after a password label (password format sha512, password minimum-length 8 ...), not a value.
_PASSWORD_SETTING = re.compile(r'(?:minimum|maximum)-[a-z-]+|format|change-type|lockout-period|retry-options|'
                               r'history|policy|options')
_BGP_ACTION = frozenset(('add', 'delete', 'set'))
_BGP_FOLLOWER = frozenset(('members', 'invert-match'))
# Crypt hashes ($1$ MD5, $5$/$6$ SHA, $9$ Junos ...), wherever they occur.
_HASH = re.compile(r'\$(?:1|2[abxy]|5|6|8|9|y|gy|sha1|md5)\$(?:\\.|[^\s"\\;{}\[\]])*')
_PEM = '-----BEGIN'
_PEM_END = '-----END'
_HEADER = re.compile(r'(\s*)\[(edit(?: [^\]]*)?)\](\s*)')
_SIGN = re.compile(r'([-+] )(.*)', re.S)


class _Token:
    __slots__ = ('start', 'end', 'text', 'kind')

    def __init__(self, match):
        self.start, self.end, self.text = match.start(), match.end(), match.group()
        if self.text[0] == '"':
            self.kind = 'quote' if match.group(1) is not None else 'open'
        elif self.text in ';{}[]':
            self.kind = 'punct'
        else:
            self.kind = 'word'

    @property
    def value(self):
        return self.kind in ('word', 'quote', 'open')


def _closing_quote(text):
    """Index of the first unescaped double quote of ``text``, or -1."""
    position = 0
    while position < len(text):
        character = text[position]
        if character == '\\':
            position += 2
            continue
        if character == '"':
            return position
        position += 1
    return -1


def _free_text(text):
    """Mask hashes and PEM text inside free text (a description, a comment, a quoted value)."""
    count = 0
    start = text.find(_PEM)
    if start >= 0:
        text, count = text[:start] + MASK, 1
    text, found = _HASH.subn(MASK, text)
    return text, count + found


def _known(text, known):
    count = 0
    for value in known:
        found = text.count(value)
        if found:
            text, count = text.replace(value, MASK), count + found
    return text, count


class Masker:
    """Masks the secret values of Junos lines one by one; keeps the state of a value that spans lines.

    ``line(text, context)`` returns ``(masked, count)``: ``count`` is the number of masked values in the line.
    ``context`` is the statement path of the enclosing hierarchy (``[edit ...]`` header and open braces) when the
    caller knows it, otherwise ``None``.
    """

    def __init__(self, known=()):
        self.known = tuple(sorted({value for value in known if value}, key=len, reverse=True))
        self.state = None   # None | 'secret' (masked quoted value) | 'text' (public quoted value) | 'pem'

    @property
    def open(self):
        """True while a quoted value or a bare PEM block continues on the next line."""
        return self.state is not None

    def line(self, text, context=None):
        text, count = _known(text, self.known)
        if self.state == 'pem':
            if _PEM_END in text:
                self.state = None
            return _indent(text) + MASK, count + 1
        if self.state in ('secret', 'text'):
            close = _closing_quote(text)
            head, tail = (text, None) if close < 0 else (text[:close], text[close + 1:])
            if self.state == 'text':
                pem = head.find(_PEM)
                if pem >= 0:
                    head, found, self.state = head[:pem] + MASK, 1, 'secret'
                else:
                    head, found = _free_text(head)
            else:
                head, found = _indent(head) + MASK, 1
            count += found
            if tail is None:
                return head, count
            self.state = None
            tail, found = self._statement(tail, context, continued=True)
            return head + '"' + tail, count + found
        stripped = text.lstrip(' \t')
        if stripped.startswith(_PEM):
            if _PEM_END not in stripped[len(_PEM):]:
                self.state = 'pem'
            return _indent(text) + MASK, count + 1
        masked, found = self._statement(text, context)
        return masked, count + found

    def _statement(self, text, context, continued=False):
        tokens = [_Token(match) for match in _TOKEN.finditer(text)]
        words = [token.text for token in tokens]
        lowered = [word.lower() for word in words]
        comment = next((index for index, word in enumerate(words) if word.startswith(('#', '/*'))), len(tokens))
        masked = set()
        if not continued:
            self._keywords(tokens, lowered, comment, context, masked)
        if any(words[index:index + 2] == ['##', 'SECRET-DATA'] for index in range(comment, len(words))):
            # The annotation names the value just before it: mask it when no keyword rule did.
            for index in range(comment - 1, -1, -1):
                if tokens[index].value:
                    masked.add(index)
                    break
                if tokens[index].text not in ';{]':
                    break
        out, position, count = [], 0, 0
        for index, token in enumerate(tokens):
            out.append(text[position:token.start])
            position = token.end
            if index in masked:
                count += 1
                if token.kind == 'quote':
                    out.append('"' + MASK + '"')
                elif token.kind == 'open':
                    out.append('"' + MASK)
                    self.state = 'secret'
                else:
                    out.append(MASK)
                continue
            if token.kind in ('quote', 'open'):
                inner = token.text[1:-1] if token.kind == 'quote' else token.text[1:]
                if token.kind == 'open':
                    self.state = 'text'
                if inner.lstrip().startswith(_PEM):
                    count += 1
                    out.append('"' + MASK + ('"' if token.kind == 'quote' else ''))
                    if token.kind == 'open':
                        self.state = 'secret'
                    continue
                if token.kind == 'open' and _PEM in inner:
                    self.state = 'secret'
                inner, found = _free_text(inner)
                count += found
                out.append('"' + inner + ('"' if token.kind == 'quote' else ''))
                continue
            word, found = _free_text(token.text)
            if found:
                word, found = MASK, 1
            count += found
            out.append(word)
        out.append(text[position:])
        return ''.join(out), count

    @staticmethod
    def _keywords(tokens, lowered, comment, context, masked):
        verb = bool(lowered) and lowered[0] in _VERBS
        absolute = verb and len(lowered) > 1 and lowered[1] in _TOP_LEVEL
        known = absolute or bool(context)
        scope = [] if verb else [word.lower() for word in context or ()]
        depth = 0

        def following(index):
            """Index of the value token right after ``index`` (None: punctuation, comment or end)."""
            nxt = index + 1
            return nxt if nxt < comment and tokens[nxt].value else None

        def mask(index):
            if index is None:
                return
            if tokens[index].kind == 'punct' and tokens[index].text == '[':
                for item in range(index + 1, comment):
                    if tokens[item].text == ']':
                        break
                    if tokens[item].value:
                        masked.add(item)
                return
            masked.add(index)

        for index in range(comment):
            token = tokens[index]
            if token.kind == 'punct':
                depth += token.text == '['
                depth -= token.text == ']' and depth > 0
                continue
            if depth or token.kind != 'word' or index in masked:
                continue
            word = lowered[index]
            before = scope + lowered[:index]
            nxt = following(index)
            bracket = index + 1 if index + 1 < comment and tokens[index + 1].text == '[' else None
            if word in _DIRECT:
                mask(nxt if nxt is not None else bracket)
            elif word == 'community':
                if nxt is None or 'policy-options' in before or (before and before[-1] in ('from', 'then')):
                    continue
                if 'snmp' in before:
                    mask(nxt)
                elif not known and lowered[nxt] not in _BGP_ACTION and (
                        nxt + 1 >= comment or lowered[nxt + 1] not in _BGP_FOLLOWER):
                    mask(nxt)
            elif word == 'pre-shared-key':
                if nxt is not None and lowered[nxt] in _PRE_SHARED_FORMAT:
                    mask(following(nxt))
                elif nxt is not None and lowered[nxt] not in ('ckn', 'cak'):
                    mask(nxt)   # `cak` (with or without `ckn <name>` before it) is a _DIRECT keyword
            elif word == 'authentication-key':
                if nxt is not None and _INTEGER.fullmatch(lowered[nxt]) and any(
                        later in ('type', 'value') for later in lowered[nxt + 1:comment]):
                    continue
                mask(nxt)
            elif word == 'value':
                if any(earlier in ('authentication-key', 'key') for earlier in lowered[:index]):
                    mask(nxt)
            elif word == 'key':
                if nxt is None:
                    continue
                algorithm = index >= 2 and _INTEGER.fullmatch(lowered[index - 1]) and _ALGORITHM.fullmatch(
                    lowered[index - 2])
                if algorithm or not _INTEGER.fullmatch(lowered[nxt]):
                    mask(nxt)
            elif word == 'password':
                if nxt is not None and not _PASSWORD_SETTING.fullmatch(lowered[nxt]):
                    mask(nxt)
            elif word in _COMPOUND:
                if nxt is not None and not _PASSWORD_SETTING.fullmatch(lowered[nxt]):
                    mask(nxt)


def _indent(text):
    return text[:len(text) - len(text.lstrip(' \t'))]


def mask_line(line, context=None, known=()):
    """``(masked, count)`` of one Junos statement without continuation state (see ``Masker.line``)."""
    return Masker(known).line(line, context)


def mask_text(text, known=()):
    """``(masked, count)`` of a whole Junos text: ``display set`` lines, the hierarchical form or a comparison.

    The ``[edit ...]`` header and the open braces give the context of a hierarchical statement; a leading
    ``+``/``-`` sign of a comparison line is kept.
    """
    masker, out, total, header, stack = Masker(known), [], 0, [], []
    for raw in text.splitlines(keepends=True):
        body = raw.rstrip('\r\n')
        end = raw[len(body):]
        if masker.open:
            masked, count = masker.line(body)
            out.append(masked + end)
            total += count
            continue
        found = _HEADER.fullmatch(body)
        if found is not None:
            masked, count = masker.line(found.group(2))
            header, stack = found.group(2).split()[1:], []
            out.append(found.group(1) + '[' + masked + ']' + found.group(3) + end)
            total += count
            continue
        sign = _SIGN.fullmatch(body)
        prefix, statement = (sign.group(1), sign.group(2)) if sign is not None else ('', body)
        context = header + [word for block in stack for word in block]
        masked, count = masker.line(statement, context or None)
        out.append(prefix + masked + end)
        total += count
        words = statement_words(statement)
        if words[-1:] == ['{']:
            stack.append([word for word in words[:-1] if word not in ('inactive:', 'protect:')])
        elif words[:1] == ['}'] and stack:
            stack.pop()
    return ''.join(out), total


def statement_words(text):
    """The words and braces of one statement before its comment (a quoted value is one word)."""
    words = []
    for match in _TOKEN.finditer(text):
        if match.group().startswith(('#', '/*')):
            break
        words.append(match.group())
    return words
