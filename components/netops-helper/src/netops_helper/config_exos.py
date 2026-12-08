"""ExtremeXOS and Switch Engine ``show configuration`` stream consumer (secret classes, redaction version 2).

This is a building block only.  It is not registered as a platform, stream or I/O path and it does
not decide whether a capture is complete or whether the account could see everything; the engine
integration that follows decides that from rc, raw identity and flags.

Policy (docs/security/secret-classes.md, the decision that no network fact is hidden):

* Every line is copied in its original order with its original text, including comments, banners,
  descriptions, unknown commands, quoted records that span lines, UPM profiles and trailing blanks.
* Only the value of a secret is replaced by ``MASK``: the dialect rules of
  ``secret_syntax.exos`` (account passwords and hashes, SNMP communities and the snmpv3 community
  index, SNMPv3 authentication and privacy keys, RADIUS/TACACS shared secrets, NTP, OSPF, VRRP, BGP
  and MACsec keys, ``configure ssh2 key``, private key blocks, ``$5$``/``$6$`` and ``#$`` values) and
  every known secret of the target (``forbidden``: inventory and vault).  The command, the user, the
  key id, addresses, names and the rest of the line stay.
* A non-ASCII character is written as its Python backslash escape (``\xe1``), so the stored text
  stays ASCII for paging by byte offsets.
* The ``ContentBuilder`` still refuses a known secret in the result (a value that collides with
  the mask itself withholds the capture).
* An obvious CLI refusal, error or pager prompt withholds the whole output, as does a stream that
  ends inside a quoted value, a private key or a UPM profile, and a stream with no configuration
  command at all.
"""

import codecs
import re
import sys

from .config_buffers import ContentBuilder, ContentLimitError, HiddenRecords
from .config_limits import ConfigurationLimits
from .configuration import (ConfigurationBudgetError, ConfigurationRedactionError,
                            ConfigurationRefusedError, _budget)
from .secret_syntax import exos as exos_syntax

MASK = exos_syntax.MASK
# The redaction scheme of docs/security/redaction-versions.md this consumer writes (the profile names it).
REDACTION_VERSION = 2

_CONTROL = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f  �]')

_PAGER = re.compile(r'--\s*More\s*--|Press\s*<\s*SPACE\s*>\s*to\s+continue', re.I)
_REFUSAL = re.compile(r'%%|(?:Error|ERROR)[ \t]*:|Permission denied\b')
# The read-only account refusal of 'show configuration' (rc 254; live 178) is a device refusal as well, but only
# as the exact whole answer with no other non-blank content: inside a quoted multi-line
# value, a UPM/PEM block or after any configuration line it is configuration content.
_READ_ONLY_REFUSAL = re.compile(r'This user does not have permissions for this command\.')
_QUOTED_STOP = re.compile(r'[\\"]')
_NEWLINE = re.compile('[\r\n]')
_UPM_OPEN = re.compile(r'create[ \t]+upm[ \t]+profile(?:[ \t]|$)')
# A configuration command: the stream holds at least one, otherwise it is not a configuration.
_COMMAND = re.compile(r'(?:configure|create|enable|disable|unconfigure|delete)[ \t]+\S')

# One feed is decoded and split in internal slices of at most _SLICE_BYTES raw bytes (smaller when
# the remaining memory budget is low).  Before a slice is touched, a conservative upper bound of its
# live working memory is reserved in the budget: the decoder's raw copy and carried bytes
# (2 bytes per raw byte), the decoded text and one line piece of it in the widest (UCS-4) form
# (4 + 4) and the UTF-8 encoding of that piece (1), plus a fixed allowance for object headers.
_SLICE_BYTES = 4096
_WORK_BASE = 512
_WORK_PER_BYTE = 12


class StreamRedactor:
    """Incremental EXOS consumer: ``feed(bytes)`` ... ``finish()`` -> (Content, HiddenRecords, count)."""

    def __init__(self, forbidden, section, *, limits=None):
        if type(section) is not str or section != 'all':
            raise ValueError('invalid configuration section')
        self.limits = ConfigurationLimits() if limits is None else limits
        if type(self.limits) is not ConfigurationLimits:
            raise ValueError('invalid configuration limits')
        forbidden = tuple(forbidden)
        if any(type(value) is not str for value in forbidden):
            raise ValueError('invalid forbidden configuration values')
        self._secrets = tuple(value for value in forbidden if value)
        # Serialized forms (-----BEGIN, $6$ ...) are no longer refused as such: a certificate or a public key is
        # configuration; private keys and hashes are masked by the dialect rules before the builder sees them.
        self._builder = ContentBuilder(self.limits.all_bytes, forbidden, serialized_markers=False)
        self._masker = exos_syntax.Masker(MASK)
        self._decoder = codecs.getincrementaldecoder('utf-8')('strict')
        self._state = 'open'
        self._raw_bytes = 0
        self._after_cr = False
        self._physical, self._physical_bytes, self._physical_memory = [], 0, 0
        self._pending, self._pending_bytes, self._pending_memory = [], 0, 0
        self._in_quote = False
        self._work = 0
        self._block = None
        self._line_number = self._error_line = 0
        self._preamble = True     # no non-blank line seen yet (no record, value or block open)
        self._read_only_refusal = False
        self._verified = self._lines = 0
        self.credential_count = 0

    def __repr__(self):
        return '<exos configuration stream state=%s lines=%d masked=%d>' % (
            self._state, self._lines, self.credential_count)

    def summary(self):
        # Same keys as the other consumers; no line is hidden, so nothing is unverified.
        return {'credential_redactions': self.credential_count,
                'unverified_count': 0,
                'unsupported_format_count': 0,
                'unverified_fields': [],
                'unverified_truncated': False}

    def close(self):
        if self._state == 'open':
            self._state = 'closed'
        self._physical.clear()
        self._pending.clear()
        self._physical_bytes = self._physical_memory = 0
        self._pending_bytes = self._pending_memory = 0
        self._builder.close()
        self._decoder = None
        self._work = 0
        self._secrets = ()
        self._block = None
        self._masker = exos_syntax.Masker(MASK)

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
        used = (self._builder.memory_bytes + self._physical_memory + self._pending_memory +
                sys.getsizeof(self._physical) + sys.getsizeof(self._pending) + self._work)
        if used > self.limits.memory_bytes:
            raise ConfigurationBudgetError('configuration memory budget exhausted for target; output withheld')
        return used

    def _feed(self, data):
        if self._state != 'open' or type(data) is not bytes:
            raise ValueError('configuration stream is not open')
        self._raw_bytes += len(data)
        if self._raw_bytes > self.limits.all_bytes:
            raise self._failure('capture-limit-exceeded')
        # The caller-owned data is only viewed (no copy); each internal slice's working memory is
        # reserved in the budget before it is decoded and released after it was consumed.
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
        if _CONTROL.search(text):
            raise ValueError('control character in configuration stream')
        start, end = 0, len(text)
        if self._after_cr and text[0] == '\n':
            start = 1
        self._after_cr = text.endswith('\r')
        # Walk the line ends in place (CR, LF and CRLF each end one line); no normalized copy and
        # no list of all parts.
        while True:
            found = _NEWLINE.search(text, start)
            stop = end if found is None else found.start()
            if stop > start:
                self._part(text[start:stop])
            if found is None:
                return
            self._line()
            start = found.end()
            if found.group() == '\r' and text.startswith('\n', start):
                start += 1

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

    def _line(self):
        line = ''.join(self._physical)
        self._physical.clear()
        self._physical_bytes = self._physical_memory = 0
        self._line_number += 1
        self._error_line = self._line_number
        stripped = line.strip(' \t')
        if _PAGER.search(line):
            raise ValueError('pager prompt in configuration stream')
        if stripped:
            # Defer until EOF: a first-line refusal followed by configuration is opaque content.
            self._read_only_refusal = self._preamble and bool(_READ_ONLY_REFUSAL.fullmatch(stripped))
            self._preamble = False
        if _REFUSAL.match(stripped):
            raise ConfigurationRefusedError()
        if self._block is not None or self._masker.open:
            self._block_line(line, stripped)
        elif not self._pending and stripped.startswith('#'):
            self._copy(line)
        else:
            self._logical(line)
        self._lines += 1
        if self._lines % 1024 == 0:
            _budget(self._memory())

    def _block_line(self, line, stripped):
        """A line of a private key (masked by the dialect) or of a UPM profile (a script, copied)."""
        if not self._masker.open and self._block == 'upm' and stripped == '.':
            self._block = None
        self._copy(line)

    def _logical(self, line):
        size = len(line.encode('utf-8')) + 1
        self._pending_bytes += size
        if self._pending_bytes > self.limits.logical_record_bytes:
            raise self._failure('capture-limit-exceeded')
        self._pending.append(line)
        self._pending_memory += sys.getsizeof(line)
        self._memory()
        self._in_quote = self._quote_state(line, self._in_quote)
        if self._in_quote:
            return
        record = '\n'.join(self._pending)
        self._pending.clear()
        self._pending_bytes = self._pending_memory = 0
        if _UPM_OPEN.match(record):
            self._block = 'upm'
        if _COMMAND.match(record):
            self._verified += 1
        self._copy(record)

    @staticmethod
    def _quote_state(line, in_quote):
        """Quote state after ``line``.  Outside a quoted value only ``"`` matters (it opens one).
        Inside, a backslash escapes the very next real character, whatever it is (``\\b``, ``\\t``,
        ``\\"``, ``\\\\``); when the backslash is the last character, the next character is the line
        end itself, so the quoted value stays open into the next line."""
        position = 0
        while True:
            if in_quote:
                found = _QUOTED_STOP.search(line, position)
                if found is None:
                    return True
                if found.group() == '"':
                    in_quote = False
                    position = found.end()
                else:
                    position = found.end() + 1  # consume the escaped character immediately
            else:
                position = line.find('"', position)
                if position < 0:
                    return False
                in_quote = True
                position += 1

    def _copy(self, text):
        """One line or logical record: the dialect masks secret values, then the known secrets of the target are
        masked; a non-ASCII character becomes its backslash escape."""
        before = self._masker.count
        text = self._masker.line(text)
        text, known = exos_syntax.mask_values(text, self._secrets, MASK)
        self.credential_count += self._masker.count - before + known
        self._emit(text.encode('ascii', 'backslashreplace') + b'\n')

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
        if self._physical:
            self._line()
        if self._read_only_refusal:
            raise ConfigurationRefusedError()
        if self._pending or self._in_quote or self._block is not None or self._masker.open:
            raise self._failure('stream-incomplete')
        if not self._verified:
            raise ValueError('no configuration command')
        _budget(self._memory())
        count = self.credential_count
        content = self._builder.finish()
        self._state = 'finished'
        return content, HiddenRecords(), count
