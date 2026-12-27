"""Juniper Junos identity/profile adapter for the public ``config_read`` and ``config_diff`` (junos config, JP10).

Same shape as the Cisco/Arista adapters.  The tested combination is model ``ex9214`` (vJunos-switch) with Junos
``26.2R1.7`` (``tests/fixtures/real/juniper_junos_els/vjunosswitch_26.2R1.7/version.txt``); another model or
release is read too and reported as ``firmware_support`` ``untested``.  The model is read
only from the ``Model:`` line and the release only from the ``Junos:`` line of ``show version``, each of which
must occur exactly once.

Capture (measured on vJunos-switch, verification): ``show configuration | display set | no-more`` over SSH exec.  Every
statement is one physical line ``set <path...>`` (``deactivate <path...>`` for an inactive statement); the first
line is ``set version <release>``.  The exit status is 0 also for an error (``error:...`` on stdout).  An
account without the view-configuration permission (class read-only) gets ``set <section> /* ACCESS-DENIED */;``
lines with exit status 0: such a capture is refused as a device refusal, never shown as a configuration.

Redaction (``JunosSetRedactor``, secret classes, redaction version 2): every line is copied; only the value of a
secret is replaced by ``<REDACTED>`` according to the Junos dialect rules of ``secret_syntax.junos`` (password
hashes, protocol, NTP and SNMPv3 keys, RADIUS/TACACS+ secrets, pre-shared keys, the SNMP community and trap-group
names, ``## SECRET-DATA`` values, PEM keys) and the known secrets of the target.  Security policies, SNMP targets,
access, groups, descriptions and every other statement are returned unchanged.  A quoted value may span lines (a
PEM key); a value still open at the end of the capture or a last line without a line ending is
``stream-incomplete``.

Live comparison with a committed rollback (``config_diff`` base ``rollback:<1-49>``, other ``running``): one
visibility probe ``show configuration | display set | match ACCESS-DENIED | count`` must answer ``Count: 0
lines`` (a read-only account sees an EMPTY compare, measured, which would look identical), then ``show
configuration | compare rollback <n> | no-more``.  ``compare_lines`` interprets the hierarchical diff (``[edit
<path>]`` headers, ``+``/``-`` statement lines, nested ``{``/``}``, comments) for the SNMP context and masks the
secret values of every line with the same rules; ``hidden_*_lines`` count the changed lines that hold a masked
value.  An unknown line shape makes the comparison incomplete. A shared candidate comparison uses the same
visibility probe and diff redactor with ``show | compare | no-more`` in a shared configuration session that makes
no edits.

Snapshots of the former allowlist profile (redaction version 1, ``junos-set-allowlist-1``) carry another
``PROFILE``: they are not read back or compared with version 2 captures; take a new capture (or approve a new
baseline).

Core reports the connection-level firmware warning separately from this field.
"""

import hashlib
import json
import re

from netops_core import credential_attributes, secret_classes, tested

from netops_core.formats import ConfigurationRefusedError

PLATFORMS = ('juniper_junos', 'juniper_junos_els')
PLATFORM = 'juniper_junos_els'
COMMAND = 'show configuration | display set | no-more'
IDENTITY_COMMANDS = ('show version | no-more',)
VISIBILITY_COMMAND = 'show configuration | display set | match ACCESS-DENIED | count'
CANDIDATE_COMPARE = 'show | compare | no-more'
TESTED = ('ex9214', '26.2R1.7')
TESTED_NAME = 'Juniper Junos'
IDENTITY_MAX_BYTES = 65536
MASK = '<REDACTED>'
ROLLBACK_MAX = 49
DIFF_MAX_BYTES = 48000

# Redaction version 2 (docs/security/redaction-versions.md): secret classes only.  The profile identifier names the
# version, so a snapshot, baseline or backup of version 1 (the allowlist profile below) is never compared with or
# paged as a version 2 capture.
REDACTION_VERSION = secret_classes.SECRET_CLASS_REDACTION_VERSION
POLICY_DESCRIPTOR = ('juniper_junos', 'config_junos_adapter.JunosSetRedactor', 'junos-set-secret-classes-2',
                     MASK, COMMAND, IDENTITY_COMMANDS, TESTED)
PROFILE = 'juniper_junos-full-%d:' % REDACTION_VERSION + hashlib.sha256(
    json.dumps(POLICY_DESCRIPTOR, separators=(',', ':')).encode('ascii')).hexdigest()
# The version 1 profile (allowlist of statement paths, '<UNVERIFIED:juniper-junos-opaque-line>' lines).
LEGACY_PROFILES = ('juniper_junos-full-1:' + hashlib.sha256(json.dumps(
    ('juniper_junos', 'config_junos_adapter.JunosSetRedactor', 'junos-set-allowlist-1',
     '<UNVERIFIED:juniper-junos-opaque-line>', COMMAND, IDENTITY_COMMANDS, TESTED),
    separators=(',', ':')).encode('ascii')).hexdigest(),)

VISIBILITY = ('account-rights-not-verified', 'formats-not-verified')

_CONTROL = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f  �]')
_MODEL = re.compile(r'Model: ([A-Za-z0-9][A-Za-z0-9_.+-]{0,63})')
_RELEASE = re.compile(r'Junos: ([0-9]{1,2}\.[0-9]{1,2}[A-Z][0-9]{1,3}(?:-S[0-9]{1,3})?(?:\.[0-9]{1,3})?)')
_VERSION_LINE = re.compile(r'set version [A-Za-z0-9][A-Za-z0-9._:-]{0,63}[ ]*')
_PAGER = re.compile(r'---\(more')
_DENIED = '/* ACCESS-DENIED */'
_ERROR = re.compile(r'[ \t]*error: ')
_COUNT = re.compile(r'Count: ([0-9]{1,9}) lines')
_ROLLBACK = re.compile(r'rollback:([1-9]|[1-4][0-9])')


def read_command(section, include_all, include_defaults, redaction='full', view='running'):
    """The capture command for the only admitted option set; anything else is refused before SSH."""
    if (type(section) is not str or section != 'all' or include_all is not True or
            include_defaults is not False or redaction != 'full' or view != 'running'):
        raise ValueError('config_platform_not_supported: juniper_junos supports only redaction full, '
                         'section all with include_all true and include_defaults false')
    return COMMAND


def _utf8_size(text):
    try:
        return len(text.encode('utf-8'))
    except UnicodeEncodeError:
        return None


def _lines(text):
    size = _utf8_size(text) if type(text) is str else None
    if (size is None or size > IDENTITY_MAX_BYTES or not text.strip() or
            _CONTROL.search(text.replace('\n', '').replace('\r', '').replace('\t', ''))):
        raise ValueError('configuration identity could not be verified')
    return text.replace('\r\n', '\n').replace('\r', '\n').split('\n')


def _one(lines, prefix, pattern):
    found = [line.strip(' \t') for line in lines if line.strip(' \t').startswith(prefix)]
    if len(found) != 1:
        raise ValueError('configuration identity could not be verified')
    match = pattern.fullmatch(found[0])
    if match is None:
        raise ValueError('configuration identity could not be verified')
    return match


def version_identity(version):
    """(model, release, release) from ``show version``; ValueError when not conclusive."""
    lines = _lines(version)
    model = _one(lines, 'Model:', _MODEL).group(1)
    release = _one(lines, 'Junos:', _RELEASE).group(1)
    return model, release, release


def firmware_record(firmware):
    return (type(firmware) is tuple and len(firmware) == 3 and all(type(item) is str and item for item in firmware)
            and _MODEL.fullmatch('Model: ' + firmware[0]) is not None
            and _RELEASE.fullmatch('Junos: ' + firmware[1]) is not None and firmware[2] == firmware[1])


def verify_identity(version):
    return version_identity(version), metadata()


def firmware_support(firmware):
    model, release, _ = firmware
    return tested.support(TESTED_NAME, release, [TESTED], model=model, function='config_read')


def metadata():
    return {'config_scope': 'device-account-visible', 'configuration_complete': False,
            'identity_scope_verified': False, 'visibility_limitations': list(VISIBILITY)}


def assess(metadata_fields, summary):
    """Same contract as the other adapters: never complete, never a verified identity, VISIBILITY once each."""
    fields = dict(metadata_fields)
    limits = []
    for name in fields['visibility_limitations']:
        if name not in VISIBILITY or name not in limits:
            limits.append(name)
    fields.update(summary)
    fields['configuration_complete'] = False
    fields['identity_scope_verified'] = False
    if fields['unverified_count'] > fields['unsupported_format_count'] and 'schema-fields-unverified' not in limits:
        limits.append('schema-fields-unverified')
    for name in VISIBILITY:
        if name not in limits:
            limits.append(name)
    fields['visibility_limitations'] = limits
    return fields


def words(text):
    """The words of a Junos statement (a quoted value is one word, quotes kept); None for unverifiable quoting."""
    result, position, size = [], 0, len(text)
    while position < size:
        while position < size and text[position] == ' ':
            position += 1
        if position >= size:
            break
        start = position
        if text[position] == '"':
            position += 1
            while position < size and text[position] != '"':
                position += 2 if text[position] == '\\' else 1
            if position >= size:
                return None
            position += 1
            if position < size and text[position] != ' ':
                return None
        else:
            while position < size and text[position] != ' ':
                if text[position] == '"':
                    return None
                position += 1
        result.append(text[start:position])
    return result


class JunosSetRedactor:
    """Capture one Junos display-set statement per line; mask only secret values; escape for the ASCII store."""

    MARKER = MASK
    DIALECT = 'juniper-junos'
    UNIT = 1
    KEPT_ENCODING = 'utf-8'
    # The dialect masks every secret value itself, crypt hashes and PEM bodies included (like NX-OS and EOS). The word
    # `ENC` is FortiOS syntax and on Junos only a name or a word of a description: it must not refuse the capture.
    SERIALIZED_MARKERS = False

    def __init__(self, forbidden, section, *, limits=None, projection=False):
        from ..disclosure.disclosure import secret_syntax_junos as secret_syntax
        super().__init__(forbidden, section, limits=limits, projection=projection)
        self._masker = secret_syntax.Masker(forbidden)
        self._SECRET = self.DIALECT + ' / secret-value'

    def _emit(self, text):
        # Preserve existing ASCII snapshots, including literal backslashes.
        if not text.isascii():
            text = text.replace('\\', '\\\\').encode('ascii', 'backslashreplace').decode('ascii')
        super()._emit(text)

    def _logical(self, line, end):
        if _PAGER.search(line):
            raise ValueError('pager prompt in configuration stream')
        if _DENIED in line or _ERROR.match(line):
            # The account does not see (part of) the configuration or the device refused the command.
            raise self.ConfigurationRefusedError()
        if self._phase == 'preamble':
            if self._BLANK.fullmatch(line):
                self._emit(line + end)
                return
            if not _VERSION_LINE.fullmatch(line):
                raise ValueError('missing set version')
            self._phase = 'body'
        masked, count = self._masker.line(line)
        if not self._masker.open:
            # Class credential-attribute (1.0.19), the last step: the same as project_credential_attributes.
            masked, found = credential_attributes.mask_set_line(masked, lambda: MASK, platform='junos')
            count += found
        for _ in range(count):
            self.credential_count += 1
            self._hidden_record(self._SECRET)
        self._emit(masked + end)

    def _end(self, line, end):
        return False

    def _last_line(self):
        raise self._failure('stream-incomplete')

    def _complete(self):
        return self._phase == 'body' and not self._masker.open

    def close(self):
        super().close()
        if getattr(self, '_masker', None) is not None:
            self._masker.known = ()


def project_credential_attributes(text):
    """(text, values masked, values masked) of a stored display-set record with class credential-attribute
    (1.0.19, netops_core.credential_attributes) applied as JunosSetRedactor applies it to a capture: a record written
    before reads as the record of the current capture (docs/security/redaction-versions.md, read projection). The
    profile does not change. Idempotent.

    The redacted count of a Junos record counts masked values (one hidden record each), so both counts are the
    number of values masked here."""
    lines = text.split('\n')
    masks = 0
    for index, line in enumerate(lines):
        if not line.startswith('set '):
            continue
        body, cr = (line[:-1], '\r') if line.endswith('\r') else (line, '')
        masked, found = credential_attributes.mask_set_line(body, lambda: MASK, platform='junos')
        if found:
            masks += found
            lines[index] = masked + cr
    if not masks:
        return text, 0, 0
    return '\n'.join(lines), masks, masks


# ----------------------------------------------------------------------------- live comparison

def live_comparison(base, other):
    """Whether the selectors request a device-side comparison with running."""
    if base == 'running':
        return other == 'candidate'
    return type(base) is str and other == 'running' and (base == 'candidate' or _ROLLBACK.fullmatch(base) is not None)


def comparison_command(base):
    if base == 'candidate':
        return CANDIDATE_COMPARE
    match = _ROLLBACK.fullmatch(base) if type(base) is str else None
    if match is None:
        raise ValueError('invalid rollback selector')
    return 'show configuration | compare rollback %d | no-more' % int(match.group(1))


def visible(output):
    """True only for the exact answer 'Count: 0 lines' of VISIBILITY_COMMAND (the account sees everything)."""
    lines = [line.strip() for line in output.replace('\r', '').split('\n') if line.strip()]
    return len(lines) == 1 and _COUNT.fullmatch(lines[0]) is not None and int(_COUNT.fullmatch(lines[0]).group(1)) == 0


_HEADER = re.compile(r'\[edit(?: ([^\]]*))?\]')
_DIFF = re.compile(r'([-+ ])( *)(\S.*)')
_REVERSE_SIGN = str.maketrans('+-', '-+')
_STATEMENT_END = re.compile(r'(.*?)[ ]*(\{|;|\}|)[ ]*(?:## SECRET-DATA)?[ ]*')


def _statement(body):
    """(words, opens, closes) of one diff statement body; None for an unknown shape."""
    text = body
    for prefix in ('inactive: ', 'protect: '):
        if text.startswith(prefix):
            text = text[len(prefix):]
    if text.startswith('/*') or text.startswith('#'):
        return None
    if text.rstrip() == '}':
        return [], False, True
    match = _STATEMENT_END.fullmatch(text)
    if match is None or match.group(2) not in ('{', ';'):
        return None
    content = match.group(1)
    if content.endswith(']') and '[' in content:
        # 'name [ a b ];' list form: the list items are values of one statement
        content = content.replace('[ ', '').replace(' ]', '')
    statement = words(content)
    if not statement:
        return None
    return statement, match.group(2) == '{', False


def _comment(body):
    """A whole-line comment of the hierarchical form (``/* ... */`` or ``# ...``)."""
    text = body.rstrip()
    return text.startswith('#') or (text.startswith('/*') and text.endswith('*/'))


def compare_lines(output, forbidden=(), *, reverse=False):
    """Mask the secret values of a hierarchical Junos comparison; every line is returned.

    Returns (lines, summary) where summary counts the added and removed lines, those of them that hold a masked
    secret value (``hidden_*_lines``) and the lines of an unknown shape (``unparsed_lines``, comparison
    incomplete; such a line is masked without its hierarchy).  ValueError for a device refusal.  With
    reverse=True, signs and counts are expressed in the opposite snapshot order from the device output.
    """
    if type(output) is not str or _utf8_size(output) is None or _CONTROL.search(
            output.replace('\n', '').replace('\r', '').replace('\t', '')):
        raise ValueError('comparison unverifiable')
    if _PAGER.search(output):
        raise ValueError('comparison unverifiable')
    lines, counts = [], {'added_lines': 0, 'removed_lines': 0, 'hidden_added_lines': 0, 'hidden_removed_lines': 0,
                         'unparsed_lines': 0}
    from ..disclosure import kmask
    from ..disclosure.disclosure import secret_syntax_junos as secret_syntax
    masker = secret_syntax.Masker(forbidden)
    header, stack = None, []
    for raw in output.replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        if not raw.strip() and not masker.open:
            continue
        if _ERROR.match(raw) or _DENIED in raw:
            raise ConfigurationRefusedError()
        found = None if masker.open else _HEADER.fullmatch(raw.strip())
        if found is not None:
            path = words(found.group(1) or '')
            stack = []
            masked, _ = masker.line('edit' + (' ' + found.group(1) if found.group(1) else ''))
            lines.append('[' + masked + ']')
            if path is None:
                header = None
                counts['unparsed_lines'] += 1
            else:
                header = path
            continue
        continuing = masker.open
        found = _DIFF.fullmatch(raw)
        sign = found.group(1) if found is not None else ' '
        if reverse:
            sign = sign.translate(_REVERSE_SIGN)
        body = found.group(3) if found is not None and header is not None and not continuing else None
        comment = body is not None and _comment(body)
        parsed = _statement(body) if body is not None and not comment else None
        if parsed is None and not comment:
            # Unknown shape (also every line of a value that spans lines): masked without its hierarchy.
            counts['unparsed_lines'] += 1
            if raw[:2] in ('+ ', '- ') or raw[:1] == ' ':
                masked, hidden = masker.line(raw[1:])
                masked = sign + masked
            else:
                masked, hidden = masker.line(raw)
        else:
            nested = [word for block in stack for word in block]
            masked, hidden = masker.line(body, header + nested)
            if parsed is not None and not masker.open:
                # Class credential-attribute (1.0.19): a leaf `<attribute> <value>;` of the same configuration that the
                # display-set capture reads (netops_core.credential_attributes).
                masked, leaf = kmask.mask_junos_leaf(masked, lambda: MASK)
                hidden += leaf
            masked = sign + found.group(2) + masked
            if parsed is not None:
                statement, opens, closes = parsed
                if closes:
                    if stack:
                        stack.pop()
                elif opens:
                    stack.append(statement)
        if sign in '+-':
            key = 'added_lines' if sign == '+' else 'removed_lines'
            counts[key] += 1
            if hidden:
                counts['hidden_' + key] += 1
        lines.append(masked)
    return lines, counts
