"""Cisco IOS / IOS XE ``show running-config`` stream consumer: every line, secret values masked.

The public IOS and IOS XE ``config_read`` path uses this stream consumer.  The engine and the identity/profile
adapters control device I/O and the firmware/model checks.  The bounded decoder/feed/error/finish scaffolding is
a local copy of the accepted ``config_exos.StreamRedactor`` (same contract, same shared ``ContentBuilder``/
``ConfigurationLimits``/error classes).

Policy (redaction version 2, docs/security/secret-classes.md): the capture returns the configuration as the
device printed it.  Each line is copied with its original line ending; only the value of a secret class is
replaced by ``MARKER`` (``<REDACTED>``) by the shared dialect rules ``secret_syntax.cisco`` (enable and user
passwords, SNMP communities and SNMPv3 keys, AAA shared secrets, protocol and FHRP keys, key-strings, PSKs,
crypt hashes, URL passwords, PEM private keys) and the known secrets of the target (``forbidden``).  Banners
are returned unchanged apart from those values; network facts (addresses, routes, ACLs, NTP and logging
servers, VRFs, route-maps, BGP communities, descriptions) are never hidden.

Structure is tracked only where a multi-line record could otherwise be read as configuration:

* a banner (any type; a one-character, raw control-character or caret ``^X`` delimiter; inline or multi-line)
  is free text up to its real closing delimiter and ``macro name`` runs up to a global ``@`` (its body lines
  are commands); an indented banner or ``macro name`` header and an unknown or malformed banner delimiter
  refuse the stream; an unclosed banner, macro or PEM private key at EOF is ``stream-incomplete``;
* a ``menu`` header outside an open banner/macro/quoted body is an unsupported multi-line format and refuses
  the whole stream;
* a ``Building configuration...`` / ``Current configuration : N bytes`` preamble and a command echo are
  recognized only as exact frames before the body; after the required global ``end`` only blank lines and an
  exact prompt may follow.

Counting: one hidden record per masked value.  ``HiddenRecords`` holds one generic entry per masked value
(an ordinal key and a label digest); nothing derived from the input is stored there.  The stored content is
ASCII: non-ASCII characters and terminal controls (a raw banner delimiter) are written as Python backslash
escapes, and a line holding one also has its backslashes doubled.
"""

import codecs
import hashlib
import re
import sys

from .config_buffers import ContentBuilder, ContentLimitError, HiddenRecords
from .config_limits import ConfigurationLimits
from .configuration import (ConfigurationBudgetError, ConfigurationRedactionError,
                            ConfigurationRefusedError, _budget)
from .secret_syntax import cisco

from netops_core.secret_classes import SECRET_CLASS_REDACTION_VERSION

# The replacement of one secret value, and the redaction version of the captures (redaction-versions.md).
MARKER = cisco.REDACTED
REDACTION_VERSION = SECRET_CLASS_REDACTION_VERSION
MAX_HIDDEN_RECORDS = 1 << 20

_CONTROL = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f  �]')
_RAW_DELIMITER = re.compile('[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]')
_ESCAPED = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
_PAGER = re.compile(r'--\s*More\s*--', re.I)
_NEWLINE = re.compile('[\r\n]')
_BLANK = re.compile('[ \t]*')

# Frames (only before the configuration body, or a prompt after the global end).
_HOST = r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}'
_ECHO = re.compile(_HOST + r'#[ ]?show[ ]+run(?:ning-config)?[ ]*')
_PREAMBLE = re.compile(r'Building configuration\.\.\.[ ]*|Current configuration : [0-9]{1,12} bytes[ ]*')
_STARTUP_ECHO = re.compile(_HOST + r'#[ ]?show[ ]+start(?:up-config)?[ ]*')
_STARTUP_FRAME = re.compile(r'Using [0-9]{1,12} out of [0-9]{1,12} bytes'
                            r'(?:, uncompressed size = [0-9]{1,12} bytes)?[ ]*'
                            r'|Uncompressed configuration from [0-9]{1,12} bytes to [0-9]{1,12} bytes[ ]*')
_COMPARISON_COMMENT = re.compile(r'! (?:Last configuration change|NVRAM config last updated) at .+')
_PROMPT = re.compile(_HOST + r'#[ ]*')
_RUNNING_SIZE = re.compile(r'Current configuration : ([1-9][0-9]{0,11}) bytes[ ]*')
_STARTUP_SIZE = re.compile(r'Using ([1-9][0-9]{0,11}) out of [0-9]{1,12} bytes'
                           r'(?:, uncompressed size = ([1-9][0-9]{0,11}) bytes)?[ ]*')
_STARTUP_COMPRESSED = re.compile(r'Uncompressed configuration from ([1-9][0-9]{0,11}) bytes'
                                 r' to ([1-9][0-9]{0,11}) bytes[ ]*')
_CAPTURE_ECHO = re.compile(_HOST + r'#[ ]?show (?:running|startup)-config[ ]*')
_NO_STARTUP = re.compile(r'(?:startup-config is not present|Non-volatile configuration memory is not present)[.]?',
                         re.I)

# Multi-line records and statements that change the structure of the stream.
_VERSION = re.compile(r'version [0-9]{1,3}(?:\.[0-9]{1,3}){1,3}[ ]*')
_HOSTNAME = re.compile(r'hostname ' + _HOST + r'[ ]*')
_BANNER_WORD = re.compile(r'banner(?:[ \t]|$)')
_BANNER = re.compile(r'banner[ ]+[a-z][a-z0-9-]{0,31}[ ]+(.+)', re.S)
_CARET = re.compile(r'\^[@A-Z\[\\\]^_]')
_PRINTABLE = re.compile(r'[\x21-\x7e]')
_MACRO = re.compile(r'macro[ ]+name(?:[ \t]|$)')
_MENU = re.compile(r'menu(?:[ \t]|$)')
# The whole answer of IOS/IOS XE when the account may not run the exec command (rc 0; live 178): a device
# refusal before any configuration line, not an unverifiable stream.
_AUTOCOMMAND = re.compile(r'Line has invalid autocommand "[^"\r\n]{0,256}"[ \t]*')

_SECRET_VALUE = 'cisco-ios / secret-value'

# Same bounded work reservation as config_exos: one feed is decoded in slices of at most
# _SLICE_BYTES raw bytes and a conservative upper bound of a slice's live working memory is
# reserved in the budget before it is touched.
_SLICE_BYTES = 4096
_WORK_BASE = 512
_WORK_PER_BYTE = 12
# While one joined physical line is classified: the line and up to two transient copies of it.
_LINE_COPIES = 3


def _banner_delimiter(line):
    """The delimiter of a banner header and the text after it, or ``None`` when unknown/malformed."""
    match = _BANNER.fullmatch(line)
    if match is None:
        return None
    rest = match.group(1)
    if _CARET.match(rest):
        delimiter = rest[:2]
    elif _RAW_DELIMITER.match(rest) or _PRINTABLE.match(rest):
        delimiter = rest[0]
    else:
        return None
    return delimiter, rest[len(delimiter):]


class StreamRedactor:
    """Incremental IOS consumer: ``feed(bytes)`` ... ``finish()`` -> (Content, HiddenRecords, count)."""

    def __init__(self, forbidden, section, *, limits=None, comparison=False, comparison_view=None, projection=False):
        # ``projection`` is accepted for the section reads; every line is copied, so it changes nothing here.
        if type(section) is not str or section != 'all':
            raise ValueError('invalid configuration section')
        self.limits = ConfigurationLimits() if limits is None else limits
        if type(self.limits) is not ConfigurationLimits:
            raise ValueError('invalid configuration limits')
        forbidden = tuple(forbidden)
        if any(type(value) is not str for value in forbidden):
            raise ValueError('invalid forbidden configuration values')
        self._masker = cisco.Masker('ios', forbidden)
        self._builder = ContentBuilder(self.limits.all_bytes, forbidden, serialized_markers=False)
        self._hidden = HiddenRecords()
        self._decoder = codecs.getincrementaldecoder('utf-8')('strict')
        self._state = 'open'
        self._raw_bytes = 0
        self._cr_held = False
        self._physical, self._physical_bytes, self._physical_memory = [], 0, 0
        self._line_memory = 0
        self._work = 0
        self._phase = 'preamble'      # preamble -> body -> ended
        self._comparison = comparison
        self._comparison_fields = set()
        self._comparison_view = comparison_view
        self._declared_size = None
        self._startup_sizes = None
        self._body_size = 0
        self._block = None            # None | 'banner' | 'macro'
        self._delimiter = None
        self._record_bytes = 0
        self._line_number = self._error_line = 0
        self._lines = 0
        self.credential_count = self.unverified_count = self.unsupported_format_count = 0

    def __repr__(self):
        return '<cisco-ios configuration stream state=%s lines=%d masked=%d>' % (
            self._state, self._lines, self.credential_count + self.unverified_count)

    def summary(self):
        return {'credential_redactions': self.credential_count,
                'unverified_count': self.unverified_count,
                'unsupported_format_count': self.unsupported_format_count,
                'unverified_fields': [],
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
        self._masker = None
        self._block = self._delimiter = None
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
                sys.getsizeof(self._physical) + self._work)
        if used > self.limits.memory_bytes:
            raise ConfigurationBudgetError('configuration memory budget exhausted for target; output withheld')
        return used

    # -- bounded decoding (copied from config_exos, plus a held CR so CRLF is kept as written) --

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
                size = min(_SLICE_BYTES, len(view) - offset, (room - _WORK_BASE) // _WORK_PER_BYTE)
                if size < 1:
                    raise ConfigurationBudgetError(
                        'configuration memory budget exhausted for target; output withheld')
                self._work = _WORK_BASE + _WORK_PER_BYTE * size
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
        # Walk the line ends in place (CR, LF and CRLF each end one line); no normalized copy and
        # no list of all parts.  A CR at the very end of a slice is held until the next character.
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
        size = self._physical_bytes
        self._physical.clear()
        self._physical_bytes = self._physical_memory = 0
        self._line_memory = _LINE_COPIES * sys.getsizeof(line)
        self._memory()
        self._line_number += 1
        self._error_line = self._line_number
        if _PAGER.search(line):
            raise ValueError('pager prompt in configuration stream')
        if self._comparison_view is not None:
            if self._comparison_frame(line):
                self._line_memory = 0
                return
            end = '\n' if end else ''
            if self._phase != 'ended':
                self._body_size += size + len(end)
        if self._block == 'banner':
            self._banner_line(line, end)
        elif self._block == 'macro':
            self._controls(line)
            self._grow(line, end)
            self._out(self._masker.command(line), end)
            if line == '@':
                self._block = None
        else:
            self._logical(line, end)
        self._line_memory = 0
        self._lines += 1
        if self._lines % 1024 == 0:
            _budget(self._memory())

    def _comparison_frame(self, line):
        if self._phase == 'ended':
            return _BLANK.fullmatch(line) is not None or _PROMPT.fullmatch(line) is not None
        if self._phase != 'preamble':
            return False
        running = self._comparison_view == 'running'
        size = (_RUNNING_SIZE if running else _STARTUP_SIZE).fullmatch(line)
        if size and self._declared_size is None:
            stored_size = int(size[1])
            expanded_size = int(size[2]) if not running and size[2] else None
            self._declared_size = expanded_size or stored_size
            if not running:
                self._startup_sizes = (stored_size, expanded_size)
            return True
        if not running and (compression := _STARTUP_COMPRESSED.fullmatch(line)):
            stored_size, expanded_size = map(int, compression.groups())
            if self._startup_sizes not in ((stored_size, None), (stored_size, expanded_size)):
                raise self._failure('stream-incomplete')
            self._startup_sizes = None
            self._declared_size = expanded_size
            return True
        if _BLANK.fullmatch(line) or _CAPTURE_ECHO.fullmatch(line) or (
                running and line.rstrip(' ') == 'Building configuration...'):
            return True
        if not running and _NO_STARTUP.fullmatch(line):
            raise ConfigurationRefusedError()
        if self._declared_size is None and not (_AUTOCOMMAND.fullmatch(line) or line.startswith('%')):
            raise self._failure('stream-incomplete')
        return False

    @staticmethod
    def _controls(line, allowed=None):
        if _CONTROL.search(line) and (allowed is None or _CONTROL.search(line.replace(allowed, ''))):
            raise ValueError('control character in configuration stream')

    def _grow(self, line, end):
        self._record_bytes += len(line.encode('utf-8')) + len(end)
        if self._record_bytes > self.limits.logical_record_bytes:
            raise self._failure('capture-limit-exceeded')

    def _open(self, block, line, end):
        """Begin one multi-line record (banner or macro) with ``line``."""
        self._block = block
        self._record_bytes = 0
        self._grow(line, end)

    def _banner_line(self, line, end):
        raw = self._delimiter if _RAW_DELIMITER.fullmatch(self._delimiter) else None
        self._controls(line, raw)
        self._grow(line, end)
        self._out(self._masker.text(line), end)
        if self._delimiter in line:
            self._block = self._delimiter = None

    def _logical(self, line, end):
        indented = line[:1] in (' ', '\t')
        body = line.lstrip(' \t')
        if _MENU.match(body):
            # An unsupported multi-line menu text (verification), indented or not and in any context.
            # Only reached outside an open banner/macro/quoted body.
            raise ValueError('unsupported menu stanza')
        if indented:
            # An indented banner/macro header is not supported: its body would be read as configuration.
            if _BANNER_WORD.match(body) or _MACRO.match(body):
                raise ValueError('indented opaque block header')
        elif self._phase != 'ended':
            if _BANNER_WORD.match(line):
                self._banner(line, end)
                return
            if _MACRO.match(line):
                self._controls(line)
                self._phase = 'body'
                self._open('macro', line, end)
                self._out(self._masker.command(line), end)
                return
        self._controls(line)
        if not indented and line.startswith('%'):
            raise ConfigurationRefusedError()
        if self._phase == 'preamble' and not indented and _AUTOCOMMAND.fullmatch(line):
            raise ConfigurationRefusedError()
        self._record(line, end, indented)

    def _banner(self, line, end):
        parsed = _banner_delimiter(line)
        if parsed is None:
            raise ValueError('unknown banner delimiter')
        delimiter, rest = parsed
        self._controls(line, delimiter if _RAW_DELIMITER.fullmatch(delimiter) else None)
        self._phase = 'body'
        self._open('banner', line, end)
        self._out(self._masker.text(line), end)
        if delimiter not in rest:
            self._delimiter = delimiter
        else:
            self._block = None

    def _record(self, line, end, indented):
        blank = _BLANK.fullmatch(line) is not None
        if self._phase == 'preamble':
            if (blank or _ECHO.fullmatch(line) or _PREAMBLE.fullmatch(line)
                    or (self._comparison and (_STARTUP_FRAME.fullmatch(line) or _STARTUP_ECHO.fullmatch(line)))):
                if not self._comparison:
                    self._out(self._masker.text(line), end)
                return
            self._phase = 'body'
        elif self._phase == 'ended':
            if blank or _PROMPT.fullmatch(line):
                if not self._comparison:
                    self._out(self._masker.text(line), end)
                return
            raise ValueError('data after configuration end')
        if self._comparison and not indented and _COMPARISON_COMMENT.fullmatch(line):
            return
        if not indented and line == 'end':
            self._phase = 'ended'
        elif self._comparison and not indented and (_VERSION.fullmatch(line) or _HOSTNAME.fullmatch(line)):
            self._comparison_fields.add(line.split(' ', 1)[0])
        self._out(self._masker.command(line), end)

    def _out(self, masked, end):
        """Emit one masked line; each masked value is one hidden record."""
        text, count = masked
        for unused in range(count):
            self.credential_count += 1
            self._hidden_record(_SECRET_VALUE)
        self._emit(text + end)

    def _hidden_record(self, label):
        if len(self._hidden) >= MAX_HIDDEN_RECORDS:
            raise self._failure('capture-limit-exceeded')
        ordinal = len(self._hidden).to_bytes(8, 'big')
        self._hidden.add(hashlib.sha256(b'cisco-ios hidden record\0' + ordinal).digest()[:16],
                         hashlib.sha256(label.encode('ascii')).digest()[:16])

    def _emit(self, text):
        if not text.isascii() or _ESCAPED.search(text):
            # The stored content is ASCII without terminal controls (a raw banner delimiter, UTF-8 text).
            text = _ESCAPED.sub(lambda found: '\\x%02x' % ord(found.group()), text.replace('\\', '\\\\'))
            text = text.encode('ascii', 'backslashreplace').decode('ascii')
        if self._comparison:
            text = text.replace('\r\n', '\n').replace('\r', '\n')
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
            self._line('')
        if (self._block is not None or self._masker.open or self._phase != 'ended'
                or (self._comparison and self._comparison_fields != {'hostname', 'version'})):
            raise self._failure('stream-incomplete')
        # IOS XE can include the configuration file's extra final newline in its reported byte count.
        if self._comparison_view is not None and self._declared_size not in (self._body_size, self._body_size + 1):
            raise self._failure('stream-incomplete')
        _budget(self._memory())
        count = self.credential_count + self.unverified_count
        if count != len(self._hidden):
            raise ValueError('hidden record count mismatch')
        content = self._builder.finish()
        hidden, self._hidden = self._hidden, None
        self._state = 'finished'
        return content, hidden, count
