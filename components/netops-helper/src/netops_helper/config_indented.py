"""Indentation-based running-config stream consumers: NX-OS and EOS (secret values masked) and the base of Junos.

``_IndentedStreamRedactor`` is the bounded decoder/feed/error/finish scaffolding shared with the Junos
``display set`` consumer (``config_junos_adapter.JunosSetRedactor``, which brings its own line grammar and keeps
lines through ``_keep``/``_hide``).  It adds no SSH command, adapter, admitted firmware, model or gate of its own;
the public ``config_read`` of NX-OS and EOS uses the consumers below through their adapters and the engine.

NX-OS and EOS (redaction version 2, docs/security/secret-classes.md): the capture returns the configuration as
the device printed it.  Every line is copied with its original line ending; only the value of a secret class is
replaced by ``MARKER`` (``<REDACTED>``) by the shared dialect rules ``secret_syntax.cisco`` (user and enable
passwords, SNMP communities and SNMPv3 keys, AAA shared secrets, OSPF/BGP/HSRP/VRRP/NTP keys, key-strings,
tokens, crypt hashes, URL passwords, PEM private keys) and the known secrets of the target (``forbidden``).
Comments, banners and descriptions are returned unchanged apart from those values.

Structure is tracked only where a multi-line record could otherwise be read as configuration: a banner
(NX-OS: delimiter as written; EOS: ``banner login|motd`` up to an exact ``EOF`` line) and an EOS here-document
(``action bash`` / ``comment`` up to an ``EOF`` line).  An indented banner header or an unknown banner form
refuses the stream; an unclosed banner, here-document or PEM private key at EOF is ``stream-incomplete``.
Completeness: EOS requires the global ``end`` (after it only blank lines).  NX-OS prints no ``end``: the first
non-blank line must be the exact ``!Command: show running-config`` frame and the last physical line must be
terminated by a line ending before ``finish()`` (EOF); a later public path still has to report the capture as
not provably complete.  Counting: one hidden record per masked value (an ordinal key and a label digest);
nothing derived from the input is stored there.  The stored content is ASCII: non-ASCII characters are written
as Python backslash escapes and a line holding one also has its backslashes doubled.
"""

import codecs
import hashlib
import re
import sys

from .config_buffers import ContentBuilder, ContentLimitError, HiddenRecords
from .config_limits import ConfigurationLimits
from .configuration import (ConfigurationBudgetError, ConfigurationRedactionError,
                            ConfigurationRefusedError, _budget)
from netops_core.disclosure import secret_syntax_cisco as cisco

from netops_core.secret_classes import SECRET_CLASS_REDACTION_VERSION

# The replacement of one secret value on NX-OS and EOS, and the redaction version of their captures.
NXOS_MARKER = EOS_MARKER = cisco.REDACTED
REDACTION_VERSION = SECRET_CLASS_REDACTION_VERSION
MAX_HIDDEN_RECORDS = 1 << 20

_CONTROL = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd]')
_PAGER = re.compile(r'--\s*More\s*--', re.I)
_NEWLINE = re.compile('[\r\n]')
_BLANK = re.compile('[ \t]*')
_QUOTED_STOP = re.compile(r'[\\"]')
_END = re.compile(r'end[ ]*')

# Multi-line records.
_BANNER_WORD = re.compile(r'banner(?:[ \t]|$)')
_NXOS_BANNER = re.compile(r'banner[ ]+[a-z][a-z0-9-]{0,31}[ ]+(.+)', re.S)
_EOS_BANNER = re.compile(r'banner (?:login|motd)[ ]*')
_CARET = re.compile(r'\^[@A-Z\[\\\]^_]')
_PRINTABLE = re.compile(r'[\x21-\x7e]')
_HEREDOC = re.compile(r'(?:action bash|comment)[ ]*')
_HEREDOC_END = 'EOF'
_PEM_BEGIN = '-----BEGIN'
_PEM_END = '-----END'

# Junos (config_junos_adapter): secret keywords and password hashes hide an otherwise allowed line.
_SECRET_TEXT = ('password', 'secret', 'passphrase', 'cvauth', 'community', 'localizedkey',
                'key-string', 'authentication-key', 'message-digest-key')
_SECRET_TOKENS = frozenset(('key', 'auth', 'priv', 'md5', 'sha'))
_TOKEN_SPLIT = re.compile(r'[ \t",=:]+')
# Recognizable password hashes: a hit hides the whole line whatever ``forbidden`` holds (the shared
# ContentBuilder markers only know '$6$' / '$9$').  crypt prefixes $1$ (MD5, Cisco type 5), $2a$/
# $2b$/$2x$/$2y$ (bcrypt), $5$ (SHA-256), $6$ (SHA-512), $7$ (scrypt), $8$/$9$ (Cisco type 8/9),
# $y$/$gy$ (yescrypt), $sha1$, $md5$, $argon2*$; and the Cisco type 7 form '7 <seed><hex pairs>':
# a decimal seed 00-15 followed by an even number (at least 2: a one-character password is one
# encrypted byte, '7 0005', review) of hex digits.  The value is bounded by
# anything that is not a word character on the left and anything that is not a hex digit on the right,
# so trailing punctuation (',', ';', ')', '.', ...) still matches; a plain number such
# as '7 2026' (seed 20) is not a type 7 value; '7 1500' has the type 7 shape and is hidden (security
# first).
_CRYPT_HASH = re.compile(r'\$(?:1|2[abxy]?|5|6|7|8|9|y|gy|sha1|md5|argon2(?:i|d|id))[$,]', re.I)
_TYPE7 = re.compile(r'(?<![0-9A-Za-z_])7[ \t]+(?:0[0-9]|1[0-5])(?:[0-9A-Fa-f]{2})+(?![0-9A-Fa-f])')

# Upper bound of one context stack entry (list slot, tuple, indentation int) in the memory budget.
_STACK_ENTRY = 128


def _password_hash(text):
    return _CRYPT_HASH.search(text) is not None or _TYPE7.search(text) is not None


def _secret_word(text):
    lowered = text.lower()
    if any(word in lowered for word in _SECRET_TEXT):
        return True
    return any(token in _SECRET_TOKENS for token in _TOKEN_SPLIT.split(lowered))


class _IndentedStreamRedactor:
    """Incremental consumer: ``feed(bytes)`` ... ``finish()`` -> (Content, HiddenRecords, count)."""

    MARKER = None
    DIALECT = None
    UNIT = 0
    KEPT_ENCODING = 'ascii'
    # The shared ContentBuilder refuses serialized secret markers ('-----BEGIN', 'ENC ', '$6$', '$9$') in the
    # output; a consumer that masks the values itself (NX-OS, EOS) turns this off.
    SERIALIZED_MARKERS = True

    def __init__(self, forbidden, section, *, limits=None, projection=False):
        if type(section) is not str or section != 'all':
            raise ValueError('invalid configuration section')
        self.limits = ConfigurationLimits() if limits is None else limits
        if type(self.limits) is not ConfigurationLimits:
            raise ValueError('invalid configuration limits')
        forbidden = tuple(forbidden)
        if any(type(value) is not str for value in forbidden):
            raise ValueError('invalid forbidden configuration values')
        self._secrets = tuple(value.encode('utf-8') for value in forbidden if value)
        self._builder = ContentBuilder(self.limits.all_bytes, forbidden, serialized_markers=self.SERIALIZED_MARKERS)
        self._hidden = HiddenRecords()
        self._decoder = codecs.getincrementaldecoder('utf-8')('strict')
        self._projection = projection
        self._marker = self.MARKER
        self._state = 'open'
        self._raw_bytes = 0
        self._cr_held = False
        self._physical, self._physical_bytes, self._physical_memory = [], 0, 0
        self._line_memory = 0
        self._work = 0
        self._phase = 'preamble'      # preamble -> body -> ended (EOS only)
        self._stack = []              # [(indent, context)] of the open parents
        self._block = None            # None | 'banner' | 'eof' | 'heredoc' | 'pem' | 'continuation'
        self._delimiter = None
        self._pem_end = None          # the exact '-----END <label>-----' closing the open PEM block
        self._in_quote = False
        self._record_bytes = 0
        self._line_number = self._error_line = 0
        self._lines = 0
        self.credential_count = self.unverified_count = self.unsupported_format_count = 0
        self._labels = []
        prefix = self.DIALECT + ' / '
        (self._UNSUPPORTED, self._SUBLINE, self._MODE, self._COMMENT, self._MULTILINE, self._BLOCK,
         self._RESERVED, self._CREDENTIAL, self._KEYWORD, self._HASH) = (
            prefix + label for label in (
                'unsupported-statement', 'unsupported-sub-line', 'opaque-mode-line', 'comment-line',
                'multiline-record', 'opaque-block', 'reserved-marker-collision', 'forbidden-value',
                'secret-keyword', 'password-hash'))
        self._format_labels = frozenset((self._MULTILINE, self._BLOCK))

    def __repr__(self):
        return '<%s configuration stream state=%s lines=%d masked=%d>' % (
            self.DIALECT, self._state, self._lines, self.credential_count + self.unverified_count)

    def summary(self):
        return {'credential_redactions': self.credential_count,
                'unverified_count': self.unverified_count,
                'unsupported_format_count': self.unsupported_format_count,
                'unverified_fields': list(self._labels),
                'unverified_truncated': False}

    def close(self):
        if self._state == 'open':
            self._state = 'closed'
        self._physical.clear()
        self._physical_bytes = self._physical_memory = self._line_memory = 0
        self._builder.close()
        self._hidden = None
        self._decoder = None
        self._work = 0
        self._secrets = ()
        self._stack = []
        self._block = self._delimiter = self._pem_end = None
        self._cr_held = False

    def _failure(self, reason):
        line = self._line_number if reason == 'stream-incomplete' else self._error_line
        return ConfigurationRedactionError(reason, line=line or None)

    def _run(self, step, *args):
        # Only the existing safe categories leave this class; the internal exception (which may
        # reference raw input, e.g. UnicodeDecodeError.object) is dropped, never chained.
        failure = None
        try:
            return None, step(*args)
        except (ConfigurationBudgetError, ConfigurationRefusedError, ConfigurationRedactionError) as exc:
            failure = exc
        except ContentLimitError:
            failure = self._failure('capture-limit-exceeded')
        except Exception:
            failure = self._failure('redaction-unverifiable')
        failure.__traceback__ = failure.__context__ = failure.__cause__ = None
        self.close()
        return failure, None

    def feed(self, data):
        failure, unused = self._run(self._feed, data)
        data = None
        if failure is not None:
            raise failure

    def finish(self):
        failure, result = self._run(self._finish)
        self.close()
        if failure is not None:
            raise failure
        return result

    def _memory(self):
        hidden = self._hidden.memory_bytes if self._hidden is not None else 0
        used = (self._builder.memory_bytes + self._physical_memory + self._line_memory + hidden +
                sys.getsizeof(self._physical) + _STACK_ENTRY * len(self._stack) + self._work)
        if used > self.limits.memory_bytes:
            raise ConfigurationBudgetError('configuration memory budget exhausted for target; output withheld')
        return used

    # -- bounded decoding (same as the IOS consumer, with a held CR so CRLF is kept as written) --

    _SLICE_BYTES = 4096
    _WORK_BASE = 512
    _WORK_PER_BYTE = 12
    _LINE_COPIES = 3

    def _feed(self, data):
        if self._state != 'open' or type(data) is not bytes:
            raise ValueError('configuration stream is not open')
        self._raw_bytes += len(data)
        if self._raw_bytes > self.limits.all_bytes:
            raise self._failure('capture-limit-exceeded')
        view = memoryview(data)
        try:
            offset = 0
            while offset < len(view):
                self._work = 0
                room = self.limits.memory_bytes - self._memory()
                size = min(self._SLICE_BYTES, len(view) - offset,
                           (room - self._WORK_BASE) // self._WORK_PER_BYTE)
                if size < 1:
                    raise ConfigurationBudgetError(
                        'configuration memory budget exhausted for target; output withheld')
                self._work = self._WORK_BASE + self._WORK_PER_BYTE * size
                self._memory()
                self._text(self._decoder.decode(view[offset:offset + size], final=False))
                offset += size
        finally:
            self._work = 0
            view.release()

    def _text(self, text):
        if not text:
            return
        start, end = 0, len(text)
        if self._cr_held:
            self._cr_held = False
            if text[0] == '\n':
                start = 1
                self._line('\r\n')
            else:
                self._line('\r')
        while True:
            found = _NEWLINE.search(text, start)
            stop = end if found is None else found.start()
            if stop > start:
                self._part(text[start:stop])
            if found is None:
                return
            start = found.end()
            if found.group() == '\n':
                self._line('\n')
            elif start == end:
                self._cr_held = True
                return
            elif text[start] == '\n':
                start += 1
                self._line('\r\n')
            else:
                self._line('\r')

    def _part(self, part):
        self._physical_bytes += len(part.encode('utf-8'))
        if self._physical_bytes > self.limits.physical_line_bytes:
            raise self._failure('capture-limit-exceeded')
        if len(self._physical) >= 64:
            joined = ''.join(self._physical)
            self._physical[:] = [joined]
            self._physical_memory = sys.getsizeof(joined)
        self._physical.append(part)
        self._physical_memory += sys.getsizeof(part)
        self._memory()

    # -- line grammar --

    def _line(self, end):
        line = ''.join(self._physical)
        self._physical.clear()
        self._physical_bytes = self._physical_memory = 0
        self._line_memory = self._LINE_COPIES * sys.getsizeof(line)
        self._memory()
        self._line_number += 1
        self._error_line = self._line_number
        if _PAGER.search(line):
            raise ValueError('pager prompt in configuration stream')
        self._controls(line)
        if self._block is None:
            if self._projection:
                # Retain only whether the line was indented. Opaque blocks reuse the opener's marker.
                self._marker = ' ' + self.MARKER if line.startswith(' ') else self.MARKER
            self._logical(line, end)
        else:
            self._grow(line, end)
            self._emit(self._marker + end)
            self._block_line(line)
        self._line_memory = 0
        self._lines += 1
        if self._lines % 1024 == 0:
            _budget(self._memory())

    def _block_line(self, line):
        """Advance the open opaque block with one more (already hidden) physical line."""
        if self._block == 'banner':
            if self._delimiter in line:
                self._block = self._delimiter = None
        elif self._block == 'eof':
            if line == _HEREDOC_END:
                self._block = None
        elif self._block == 'heredoc':
            if line.strip(' ') == _HEREDOC_END:
                self._block = None
        elif self._block == 'pem':
            body = line.lstrip(' ')
            if body == self._pem_end:
                self._block = self._pem_end = None
            elif _PEM_END in line or _PEM_BEGIN in line:
                # A foreign or malformed boundary: the block end cannot be verified.
                raise ValueError('unverifiable PEM boundary')
        else:
            state = self._quote_state(line, self._in_quote)
            if state is None:
                self._block = None
            self._in_quote = state == 'quote'

    def _controls(self, line):
        if _CONTROL.search(line):
            raise ValueError('control character in configuration stream')

    def _grow(self, line, end):
        self._record_bytes += len(line.encode('utf-8')) + len(end)
        if self._record_bytes > self.limits.logical_record_bytes:
            raise self._failure('capture-limit-exceeded')

    def _open(self, block, line, end):
        """Hide ``line`` as the first line of one opaque multi-line record."""
        self._block = block
        self._record_bytes = 0
        self._grow(line, end)
        self._hide(self._MULTILINE if block == 'continuation' else self._BLOCK, end)

    @staticmethod
    def _quote_state(line, in_quote):
        """``'quote'`` when a quoted value stays open after ``line``, ``'escape'`` when the line
        ends in a backslash outside a quoted value, otherwise ``None``.  Inside a quoted value a
        backslash escapes the very next character; a final backslash keeps the value open."""
        position = 0
        while True:
            if in_quote:
                found = _QUOTED_STOP.search(line, position)
                if found is None:
                    return 'quote'
                if found.group() == '"':
                    in_quote = False
                    position = found.end()
                else:
                    position = found.end() + 1
            else:
                found = line.find('"', position)
                if found < 0:
                    return 'escape' if line.endswith('\\') else None
                in_quote = True
                position = found + 1

    def _logical(self, line, end):
        """The line grammar of the dialect (one complete physical line outside an open block)."""
        raise NotImplementedError

    def _keep(self, line, end):
        """Emit a verified line unchanged unless it holds a forbidden value, a reserved marker or a
        secret keyword."""
        data = (line + end).encode(self.KEPT_ENCODING)
        if any(secret in data for secret in self._secrets):
            self.credential_count += 1
            self._hidden_record(self._CREDENTIAL)
            self._emit(self._marker + end)
            return False
        if _secret_word(line):
            self.credential_count += 1
            self._hidden_record(self._KEYWORD)
            self._emit(self._marker + end)
            return False
        if _password_hash(line):
            self.credential_count += 1
            self._hidden_record(self._HASH)
            self._emit(self._marker + end)
            return False
        if any(marker in data for marker in self._builder.forbidden):
            self._hide(self._RESERVED, end)
            return False
        self._emit(line + end)
        return True

    def _hide(self, label, end):
        self.unverified_count += 1
        if label in self._format_labels:
            self.unsupported_format_count += 1
        if label not in self._labels:
            self._labels.append(label)
        self._hidden_record(label)
        self._emit(self._marker + end)

    def _hidden_record(self, label):
        if len(self._hidden) >= MAX_HIDDEN_RECORDS:
            raise self._failure('capture-limit-exceeded')
        ordinal = len(self._hidden).to_bytes(8, 'big')
        self._hidden.add(hashlib.sha256(self.DIALECT.encode('ascii') + b' hidden record\0' + ordinal).digest()[:16],
                         hashlib.sha256(label.encode('ascii')).digest()[:16])

    def _emit(self, text):
        self._builder.add(text)
        self._memory()

    def _finish(self):
        if self._state != 'open' or not self._raw_bytes:
            raise self._failure('stream-incomplete')
        try:
            tail = self._decoder.decode(b'', final=True)
        except UnicodeDecodeError:
            tail = None
        if tail is None:
            raise self._failure('stream-incomplete')
        self._text(tail)
        if self._cr_held:
            self._cr_held = False
            self._line('\r')
        elif self._physical:
            self._last_line()
        if self._block is not None or self._pending() or not self._complete():
            raise self._failure('stream-incomplete')
        _budget(self._memory())
        count = self.credential_count + self.unverified_count
        if count != len(self._hidden):
            raise ValueError('hidden record count mismatch')
        content = self._builder.finish()
        hidden, self._hidden = self._hidden, None
        self._state = 'finished'
        return content, hidden, count

    def _pending(self):
        """True while a multi-line value of the dialect is still open at the end of the stream."""
        return False

    # -- dialect hooks --

    def _preamble(self, line, end):
        raise NotImplementedError

    def _end(self, line, end):
        raise NotImplementedError

    def _banner(self, line, end):
        raise NotImplementedError

    def _heredoc(self, body):
        raise NotImplementedError

    def _last_line(self):
        raise NotImplementedError

    def _complete(self):
        raise NotImplementedError


class _MaskingStreamRedactor(_IndentedStreamRedactor):
    """NX-OS and EOS: every line copied, the values of the secret classes masked (``secret_syntax.cisco``)."""

    SERIALIZED_MARKERS = False
    RULES = None    # the dialect of secret_syntax.cisco

    def __init__(self, forbidden, section, *, limits=None, projection=False):
        # ``projection`` is accepted for the section reads; every line is copied, so it changes nothing here.
        forbidden = tuple(forbidden)
        super().__init__(forbidden, section, limits=limits, projection=projection)
        self._masker = cisco.Masker(self.RULES, forbidden)
        self._commands = False        # the open here-document holds commands (EOS ``action bash``)
        self._SECRET = self.DIALECT + ' / secret-value'

    def summary(self):
        return {'credential_redactions': self.credential_count, 'unverified_count': 0,
                'unsupported_format_count': 0, 'unverified_fields': [], 'unverified_truncated': False}

    def close(self):
        super().close()
        self._masker = None

    def _line(self, end):
        line = ''.join(self._physical)
        self._physical.clear()
        self._physical_bytes = self._physical_memory = 0
        self._line_memory = self._LINE_COPIES * sys.getsizeof(line)
        self._memory()
        self._line_number += 1
        self._error_line = self._line_number
        if _PAGER.search(line):
            raise ValueError('pager prompt in configuration stream')
        self._controls(line)
        if self._block is None:
            self._logical(line, end)
        else:
            self._grow(line, end)
            self._out(self._masker.command(line) if self._commands else self._masker.text(line), end)
            self._block_line(line)
        self._line_memory = 0
        self._lines += 1
        if self._lines % 1024 == 0:
            _budget(self._memory())

    def _open(self, block, line, end):
        """Emit ``line`` as the first line of one multi-line record (banner or here-document)."""
        self._block = block
        self._record_bytes = 0
        self._grow(line, end)
        self._out(self._masker.text(line), end)

    def _logical(self, line, end):
        if _BLANK.fullmatch(line):
            self._out(self._masker.text(line), end)
            return
        body = line.lstrip(' ')
        indent = len(line) - len(body)
        if self._phase == 'ended':
            raise ValueError('data after configuration end')
        if not indent and body.startswith('%'):
            raise ConfigurationRefusedError()
        if self._phase == 'preamble':
            self._phase = 'body'
            if self._preamble(line, end):
                return
        if _BANNER_WORD.match(body):
            if indent:
                # Its text would be read as configuration.
                raise ValueError('indented banner header')
            self._banner(line, end)
            return
        if not indent and self._end(line, end):
            return
        if self._heredoc(body):
            self._commands = body.startswith('action')
            self._open('heredoc', line, end)
            return
        self._out(self._masker.command(line), end)

    def _out(self, masked, end):
        """Emit one masked line; each masked value is one hidden record."""
        text, count = masked
        for unused in range(count):
            self.credential_count += 1
            self._hidden_record(self._SECRET)
        self._emit(text + end)

    def _emit(self, text):
        if not text.isascii():
            text = text.replace('\\', '\\\\').encode('ascii', 'backslashreplace').decode('ascii')
        super()._emit(text)

    def _pending(self):
        return self._masker.open


_NXOS_HEADER = re.compile(r'!Command: show running-config[ ]*')


class NxosStreamRedactor(_MaskingStreamRedactor):
    """Cisco NX-OS ``show running-config``: two-space indentation, no ``!`` separators, no ``end``."""

    MARKER = NXOS_MARKER
    DIALECT = 'cisco-nxos'
    RULES = 'nxos'
    UNIT = 2

    def _preamble(self, line, end):
        # The first non-blank line must be the exact command frame; anything else is not a verified
        # start of a running-config.
        if not _NXOS_HEADER.fullmatch(line):
            raise ValueError('missing running-config header')
        self._out(self._masker.text(line), end)
        return True

    def _end(self, line, end):
        return False  # NX-OS prints no 'end'; an unindented 'end' is an ordinary statement

    def _banner(self, line, end):
        match = _NXOS_BANNER.fullmatch(line)
        if match is None:
            raise ValueError('unknown banner form')
        rest = match.group(1)
        if _CARET.match(rest):
            delimiter = rest[:2]
        elif _PRINTABLE.match(rest):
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


class EosStreamRedactor(_MaskingStreamRedactor):
    """Arista EOS ``show running-config``: three-space indentation, ``!`` separators, final ``end``."""

    MARKER = EOS_MARKER
    DIALECT = 'arista-eos'
    RULES = 'eos'
    UNIT = 3

    def _preamble(self, line, end):
        return False  # the '! Command:' / '! device:' comment frame is an ordinary comment

    def _end(self, line, end):
        if not _END.fullmatch(line):
            return False
        self._phase = 'ended'
        self._out(self._masker.text(line), end)
        return True

    def _banner(self, line, end):
        if not _EOS_BANNER.fullmatch(line):
            raise ValueError('unknown banner form')
        # EOS ends the banner text with an exact, unindented 'EOF' line.
        self._commands = False
        self._open('eof', line, end)

    def _heredoc(self, body):
        return _HEREDOC.fullmatch(body) is not None

    def _last_line(self):
        self._line('')

    def _complete(self):
        return self._phase == 'ended'


class EosComparisonRedactor(EosStreamRedactor):
    """Read a framed EOS capture and omit the command-specific transport header from comparisons."""

    def __init__(self, forbidden, section, *, limits, command):
        super().__init__(forbidden, section, limits=limits)
        self._command = command
        self._header = re.compile(r'! Command: ' + re.escape(command) + r'(?: at line [0-9]+)?')
        self._frame = 'start'

    def _logical(self, line, end):
        if self._frame == 'body':
            super()._logical(line, '\n')
            return
        if self._frame == 'start':
            if _BLANK.fullmatch(line):
                return
            if line == '> ' + self._command:
                self._frame = 'command'
                return
        if self._frame in ('start', 'command') and self._header.fullmatch(line):
            self._frame = 'device'
            return
        if self._frame == 'device':
            if line.startswith(('! Startup-config last modified at ', '! Time: ')):
                return
            if re.fullmatch(r'! device: [^ ]+ \([A-Za-z0-9_.+-]+, EOS-[^\r\n]+\)', line):
                self._frame = 'body'
                return
        if line.lstrip(' ').startswith('%'):
            raise ConfigurationRefusedError()
        raise self._failure('stream-incomplete')

    def _last_line(self):
        raise self._failure('stream-incomplete')
