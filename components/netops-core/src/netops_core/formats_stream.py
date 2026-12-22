"""Shared scaffolding of the line stream consumers of a full configuration (redaction version 2).

A dialect consumer (``feed(bytes)`` ... ``finish()`` -> (Content, HiddenRecords, count)) keeps its line grammar,
its memory accounting (``_memory``), its line splitting (``_text``/``_line``), ``close`` and its result.  This base
holds only what every such consumer does the same way: the argument checks, the bounded incremental UTF-8
decoding in slices with the work reservation, the joining of one physical line, the safe error categories and the
end of the decoded stream.  Besides the standard library only ``formats`` and ``config_limits`` of Core are used.
"""

import codecs
import sys

from .config_limits import ConfigurationLimits
from .formats import (ConfigurationBudgetError, ConfigurationRedactionError, ConfigurationRefusedError,
                      ContentLimitError)

# One feed is decoded and split in internal slices of at most _SLICE_BYTES raw bytes (smaller when
# the remaining memory budget is low).  Before a slice is touched, a conservative upper bound of its
# live working memory is reserved in the budget: the decoder's raw copy and carried bytes
# (2 bytes per raw byte), the decoded text and one line piece of it in the widest (UCS-4) form
# (4 + 4) and the UTF-8 encoding of that piece (1), plus a fixed allowance for object headers.
_SLICE_BYTES = 4096
_WORK_BASE = 512
_WORK_PER_BYTE = 12


class LineStreamRedactor:
    """Base of a dialect stream consumer; the subclass defines ``_memory``, ``_text``, ``_line``, ``close`` and
    ``_finish``."""

    def _arguments(self, forbidden, section, limits):
        """Check the section, the limits and the known secrets; sets ``limits`` and returns ``forbidden`` as a tuple."""
        if type(section) is not str or section != 'all':
            raise ValueError('invalid configuration section')
        self.limits = ConfigurationLimits() if limits is None else limits
        if type(self.limits) is not ConfigurationLimits:
            raise ValueError('invalid configuration limits')
        forbidden = tuple(forbidden)
        if any(type(value) is not str for value in forbidden):
            raise ValueError('invalid forbidden configuration values')
        return forbidden

    def _open_stream(self):
        """The decoder and the counters of a new stream."""
        self._decoder = codecs.getincrementaldecoder('utf-8')('strict')
        self._state = 'open'
        self._raw_bytes = 0
        self._physical, self._physical_bytes, self._physical_memory = [], 0, 0
        self._work = 0
        self._line_number = self._error_line = 0
        self._lines = 0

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

    def _end_of_stream(self):
        """Decode the rest of the stream (``_text``); an empty, closed or cut UTF-8 stream is incomplete."""
        if self._state != 'open' or not self._raw_bytes:
            raise self._failure('stream-incomplete')
        try:
            tail = self._decoder.decode(b'', final=True)
        except UnicodeDecodeError:
            tail = None
        if tail is None:
            raise self._failure('stream-incomplete')
        self._text(tail)
