"""Shared indentation parser, bounded configuration streams and secret grammar contracts."""

from __future__ import annotations

import codecs
import hashlib
import re
import sys
from array import array
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol

from .secret_classes import SECRET_CLASS_REDACTION_VERSION


class CommandMasker(Protocol):
    """State is local to one stream. Each result includes the number of masked values."""

    @property
    def open(self) -> bool: ...
    def command(self, line: str) -> tuple[str, int]: ...
    def text(self, line: str) -> tuple[str, int]: ...


class CommandGrammar(Protocol):
    def Masker(self, dialect: str, secrets: Iterable[str] = ()) -> CommandMasker: ...


class LineMasker(Protocol):
    @property
    def open(self) -> bool: ...
    def line(self, text: str) -> str: ...


class LineGrammar(Protocol):
    def Masker(self, mask: str = ...) -> LineMasker: ...


class TextGrammar(Protocol):
    def mask_line(self, line: str, known: Iterable[str] = ()) -> str: ...
    def mask_text(self, text: str, known: Iterable[str] = ()) -> str: ...


OPAQUE_BEGIN = re.compile(r"(?:certificate (?:ca )?[0-9A-Fa-f]+|key-string)$")
TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|\S+')
BLOCKS = (
    ("line", "vty"), ("interface",), ("vlan",), ("ip", "access-list"),
    ("ipv6", "access-list"), ("mac", "access-list"), ("management", "ssh"),
    ("management", "telnet"), ("management", "api", "http-commands"), ("vrf",),
)
FAMILIES = {
    "aaa": "aaa", "tacacs": "aaa", "tacacs-server": "aaa", "radius": "aaa",
    "radius-server": "aaa", "username": "aaa", "enable": "aaa", "snmp-server": "snmp",
    "ntp": "ntp", "logging": "logging", "feature": "feature", "nxapi": "nxapi",
}
SECTIONS = frozenset({"global", "ip ssh", *FAMILIES.values(), *(" ".join(b) for b in BLOCKS)})


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class Command:
    line: int
    tokens: tuple = field(repr=False)
    mode: str
    parents: tuple = field(repr=False)
    family: str

    def starts_with(self, *words):
        return self.tokens[:len(words)] == words


@dataclass(frozen=True)
class Configuration:
    commands: tuple
    unterminated: int | None = None

    def section(self, name):
        return tuple(item for item in self.commands if item.family == name) or None

    def matching(self, *words):
        return tuple(item for item in self.commands if item.starts_with(*words))

    @property
    def sections(self):
        return frozenset(item.family for item in self.commands)


def family(tokens):
    for prefix in (*BLOCKS, ("ip", "ssh")):
        if tokens[:len(prefix)] == prefix:
            return " ".join(prefix)
    return FAMILIES.get(tokens[0], "global")


def parse(text):
    commands, parents = [], []
    opaque = None
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if opaque:
            marker, start = opaque
            if (line == marker if marker in ("quit", "EOF") else marker in line):
                opaque = None
            continue
        if not line or line.startswith(("!", "#", ">")):
            continue
        if line == "end" or line.startswith(("Building configuration", "Current configuration")):
            continue
        banner = re.match(r"(?:banner\s+\S+|vacant-message)\s+(\^\S|\S)(.*)", line)
        if banner:
            if banner[1] not in banner[2]:
                opaque = (banner[1], number)
            continue
        if line.split() in (["banner", "motd"], ["banner", "login"], ["banner", "exec"]):
            opaque = ("EOF", number)
            continue
        if OPAQUE_BEGIN.fullmatch(line) and parents:
            opaque = ("quit", number)
            continue
        indent = len(raw) - len(raw.lstrip())
        while parents and parents[-1][0] >= indent:
            parents.pop()
        tokens = tuple(TOKEN.findall(line))
        mode = tokens[0] if tokens[0] in ("no", "default") and len(tokens) > 1 else "set"
        words = tokens[1:] if mode != "set" else tokens
        name = parents[0][1].family if parents else family(words)
        command = Command(number, words, mode, tuple(parent.tokens for _, parent in parents), name)
        commands.append(command)
        parents.append((indent, command))
    return Configuration(tuple(commands), None if opaque is None else opaque[1])


CHUNK = 65536

class ContentLimitError(ValueError):
    pass


class Content:
    def __init__(self, chunks, total, digest):
        self.chunks, self.total, self.sha256 = tuple(chunks), total, digest
        self.memory_bytes = sys.getsizeof(self) + sys.getsizeof(self.chunks) + sum(map(sys.getsizeof, self.chunks))
    def __repr__(self):
        return '<redacted content bytes=%d sha256=%s>' % (self.total, self.sha256)
    def page(self, offset, limit):
        if offset > self.total:
            raise ValueError('configuration page offset is beyond completed content')
        end = min(self.total, offset + limit)
        first, last = offset // CHUNK, (end - 1) // CHUNK if end > offset else offset // CHUNK
        data = b''.join(self.chunks[first:last+1]) if end > offset else b''
        return data[offset % CHUNK:offset % CHUNK + end - offset].decode('ascii'), end
    def lines(self):
        pending = b''
        for chunk in self.chunks:
            parts = (pending + chunk).split(b'\n')
            pending = parts.pop()
            for line in parts:
                yield line + b'\n'
        if pending:
            yield pending
    def __eq__(self, other):
        return isinstance(other, Content) and (self.total, self.sha256) == (other.total, other.sha256)

class ContentBuilder:
    def __init__(self, maximum, forbidden=(), serialized_markers=True):
        self.maximum, self.total = maximum, 0
        self.buffer, self.chunks = bytearray(), []
        self.stored_bytes = 0
        self.digest = hashlib.sha256()
        self.forbidden = tuple(v.encode() for v in forbidden if v) + ((b'-----BEGIN', b'ENC ', b'$6$', b'$9$') if serialized_markers else ())
        self.overlap = max(map(len, self.forbidden), default=1) - 1
        self.tail = b''
    @property
    def memory_bytes(self):
        return sys.getsizeof(self.buffer) + sys.getsizeof(self.chunks) + self.stored_bytes
    def add(self, data):
        if isinstance(data, str):
            data = data.encode('ascii')
        self.total += len(data)
        if self.total > self.maximum:
            raise ContentLimitError('redacted configuration exceeds safety cap')
        combined = self.tail + data
        if any(marker in combined for marker in self.forbidden):
            raise ValueError('redaction could not be verified; output withheld')
        self.tail = combined[-self.overlap:] if self.overlap else b''
        self.digest.update(data)
        self.buffer.extend(data)
        while len(self.buffer) >= CHUNK:
            chunk = bytes(self.buffer[:CHUNK])
            self.chunks.append(chunk)
            self.stored_bytes += sys.getsizeof(chunk)
            del self.buffer[:CHUNK]
    def finish(self):
        if self.buffer:
            self.chunks.append(bytes(self.buffer))
        result = Content(self.chunks, self.total, self.digest.hexdigest())
        self.close()
        return result
    def close(self):
        self.buffer.clear()
        self.chunks.clear()
        self.stored_bytes = 0
        self.forbidden, self.tail = (), b''

class HiddenRecords:
    def __init__(self):
        self.data = bytearray()
        self.index = array('I', [0]) * 16
        self.order = hashlib.sha256()
    def __len__(self):
        return len(self.data) // 32
    @property
    def memory_bytes(self):
        return sys.getsizeof(self.data) + sys.getsizeof(self.index) + sys.getsizeof(self)
    def __repr__(self):
        return '<private keyed records count=%d>' % len(self)
    def _slot(self, key, index):
        slot = int.from_bytes(key[:8], 'little') & (len(index)-1)
        while index[slot]:
            offset = (index[slot]-1)*32
            if self.data[offset:offset+16] == key:
                return slot, offset
            slot = (slot+1) & (len(index)-1)
        return slot, None
    def add(self, key, value):
        if (len(self)+1)*10 >= len(self.index)*7:
            grown = array('I', [0]) * (2*len(self.index))
            for i in range(len(self)):
                start = i*32
                slot, unused = self._slot(self.data[start:start+16], grown)
                grown[slot] = i+1
            self.index = grown
        slot, found = self._slot(key, self.index)
        if found is not None:
            raise ValueError('ambiguous configuration record; output withheld')
        self.index[slot] = len(self)+1
        self.data.extend(key)
        self.data.extend(value)
        self.order.update(key)
    def get(self, key):
        unused, found = self._slot(key, self.index)
        return None if found is None else bytes(self.data[found+16:found+32])
    def records(self):
        for i in range(0, len(self.data), 32):
            yield bytes(self.data[i:i+16]), bytes(self.data[i+16:i+32])
    def __iter__(self):
        for key, value in self.records():
            yield 'record:' + key.hex(), value

class ChangedRecords:
    def __init__(self):
        self.data = bytearray()
    def __len__(self):
        return len(self.data)//16
    @property
    def memory_bytes(self):
        return sys.getsizeof(self.data)+sys.getsizeof(self)
    def add(self, key):
        self.data.extend(key)
    def page(self, offset):
        if type(offset) is not int or not 0 <= offset <= len(self):
            raise ValueError('invalid secret change page')
        end = min(len(self), offset+256)
        rows = ['record:'+self.data[i*16:(i+1)*16].hex() for i in range(offset,end)]
        return rows, end if end < len(self) else None


class ConfigurationBudgetError(ValueError):
    pass


class ConfigurationRedactionError(ValueError):
    def __init__(self, reason, *, line=None, context=()):
        if reason not in ('stream-incomplete', 'redaction-unverifiable', 'capture-limit-exceeded'):
            raise ValueError('invalid configuration failure category')
        if line is not None and (type(line) is not int or not 1 <= line <= 2147483647):
            raise ValueError('invalid configuration failure location')
        if (type(context) is not tuple or len(context) > 32 or
                any(type(part) is not str or not re.fullmatch(r'[A-Za-z0-9_+(). -]{1,256}', part)
                    for part in context)):
            raise ValueError('invalid configuration failure context')
        self.reason, self.line, self.context = reason, line, context
        super().__init__('redaction could not be verified; output withheld')

    @property
    def location(self):
        return ((' at line ' + str(self.line)) if self.line is not None else '') + (
            (' in config ' + ' / '.join(self.context)) if self.context else '')


class ConfigurationRefusedError(ValueError):
    def __init__(self):
        super().__init__('configuration device-refused during capture; output withheld')


REDACTION_VERSION = SECRET_CLASS_REDACTION_VERSION
MAX_HIDDEN_RECORDS = 1 << 20

_CONTROL = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd]')
_PAGER = re.compile(r'--\s*More\s*--', re.I)
_NEWLINE = re.compile('[\r\n]')
_BLANK = re.compile('[ \t]*')
_QUOTED_STOP = re.compile(r'[\\"]')
_BANNER_WORD = re.compile(r'banner(?:[ \t]|$)')
_HEREDOC_END = 'EOF'
_PEM_BEGIN = '-----BEGIN'
_PEM_END = '-----END'


# Upper bound of one context stack entry (list slot, tuple, indentation int) in the memory budget.
_STACK_ENTRY = 128


class IndentedStreamRedactor:
    """Incremental consumer: ``feed(bytes)`` ... ``finish()`` -> (Content, HiddenRecords, count)."""

    MARKER = None
    DIALECT = None
    UNIT = 0
    KEPT_ENCODING = 'ascii'
    # The shared ContentBuilder refuses serialized secret markers ('-----BEGIN', 'ENC ', '$6$', '$9$') in the
    # output; a consumer that masks the values itself turns this off.
    SERIALIZED_MARKERS = True

    def __init__(self, forbidden, section, *, limits_type, budget, limits=None, projection=False):
        if type(section) is not str or section != 'all':
            raise ValueError('invalid configuration section')
        self._budget = budget
        self.limits = limits_type() if limits is None else limits
        if type(self.limits) is not limits_type:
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
        self._phase = 'preamble'      # preamble -> body -> ended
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
            self._budget(self._memory())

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

    def _secret_word(self, line):
        raise NotImplementedError

    def _password_hash(self, line):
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
        if self._secret_word(line):
            self.credential_count += 1
            self._hidden_record(self._KEYWORD)
            self._emit(self._marker + end)
            return False
        if self._password_hash(line):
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
        self._budget(self._memory())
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


class MaskingStreamRedactor(IndentedStreamRedactor):
    """Copy every line and mask secret values through the supplied grammar."""

    SERIALIZED_MARKERS = False
    RULES = None

    def __init__(self, forbidden, section, *, grammar: CommandGrammar, limits_type, budget, limits=None,
                 projection=False):
        # ``projection`` is accepted for the section reads; every line is copied, so it changes nothing here.
        forbidden = tuple(forbidden)
        super().__init__(forbidden, section, limits_type=limits_type, budget=budget,
                         limits=limits, projection=projection)
        self._masker = grammar.Masker(self.RULES, forbidden)
        self._commands = False        # the open here-document holds commands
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
            self._budget(self._memory())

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
