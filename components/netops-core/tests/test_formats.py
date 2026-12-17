"""Synthetic inputs for the common parser and stream, independent of platform bindings."""

from dataclasses import dataclass
import hashlib

import pytest

from netops_core import formats


def test_indentation_modes_and_opaque_ranges():
    config = formats.parse(
        '! header\ninterface port\n description "two words"\n  no child\n'
        ' default sibling\nbanner login ^C\nignored\n^C\nip ssh version 2\nbanner motd\nhidden'
    )
    parent, description, child, sibling = config.section("interface")
    assert description.tokens == ("description", '"two words"')
    assert child.parents == (parent.tokens, description.tokens)
    assert (child.mode, child.tokens, child.line) == ("no", ("child",), 4)
    assert (sibling.mode, sibling.parents) == ("default", (parent.tokens,))
    assert config.section("ip ssh") == config.matching("ip", "ssh")
    assert config.sections == {"interface", "ip ssh"}
    assert config.unterminated == 10
    assert "two words" not in repr(config)


def test_content_pages_lines_digest_and_limits():
    data = b'a' * (formats.CHUNK - 1) + b'bc\nlast'
    builder = formats.ContentBuilder(len(data))
    builder.add(data[:-1])
    builder.add(data[-1:])
    content = builder.finish()
    assert content.sha256 == hashlib.sha256(data).hexdigest()
    assert content.page(formats.CHUNK - 1, 3) == ('bc\n', formats.CHUNK + 2)
    assert list(content.lines()) == data.splitlines(keepends=True)
    with pytest.raises(ValueError):
        content.page(len(data) + 1, 1)
    with pytest.raises(formats.ContentLimitError):
        formats.ContentBuilder(1).add('ab')


def test_split_forbidden_value_withheld():
    builder = formats.ContentBuilder(100, ['sentinel'])
    builder.add('sen')
    with pytest.raises(ValueError, match='withheld'):
        builder.add('tinel')


def test_hidden_records_resize_duplicates_and_pagination():
    hidden, changed = formats.HiddenRecords(), formats.ChangedRecords()
    for i in range(257):
        key = i.to_bytes(16, 'little')
        hidden.add(key, key[::-1])
        changed.add(key)
    assert all(hidden.get(k) == v == k[::-1] for k, v in hidden.records())
    with pytest.raises(ValueError, match='ambiguous'):
        hidden.add(key, key)
    assert changed.page(0) == ([name for name, _ in hidden][:256], 256)
    assert changed.page(256) == (['record:' + key.hex()], None)


@dataclass
class Limits:
    all_bytes: int = 65536
    memory_bytes: int = 1048576
    physical_line_bytes: int = 1024
    logical_record_bytes: int = 2048


class Stream(formats.IndentedStreamRedactor):
    DIALECT = 'sample'
    MARKER = '<hidden>'

    def _logical(self, line, end):
        if line == 'begin':
            self._open('eof', line, end)
        else:
            self._keep(line, end)

    def _secret_word(self, line):
        return line.startswith('private ')

    def _password_hash(self, line):
        return False

    def _complete(self):
        return True

    def _last_line(self):
        self._line('')


def test_stream_chunk_boundaries_projection_and_budget():
    usage = []
    stream = Stream(['sentinel'], 'all', limits_type=Limits, budget=usage.append, projection=True)
    for byte in 'ok\r\n sentinel\rbegin\nž\nEOF\nprivate item\ntail'.encode():
        stream.feed(bytes([byte]))
    content, records, count = stream.finish()
    assert content.page(0, 100)[0] == 'ok\r\n <hidden>\r' + '<hidden>\n' * 4 + 'tail'
    assert len(records) == count == 3
    assert stream.summary()['credential_redactions'] == 2
    assert stream.summary()['unsupported_format_count'] == 1
    assert len(usage) == 1 and 0 < usage[0] <= Limits.memory_bytes


@pytest.mark.parametrize('data,reason', [
    (b'begin\nbody\n', 'stream-incomplete'),
    (b'ok\n\xc3', 'stream-incomplete'),
    (b'-- More --\n', 'redaction-unverifiable'),
    (b'bad\x00\n', 'redaction-unverifiable'),
    (b'x' * 1025, 'capture-limit-exceeded'),
    (b'begin\n' + b'x\n' * 1024, 'capture-limit-exceeded'),
])
def test_stream_withholds_invalid_input(data, reason):
    stream = Stream([], 'all', limits_type=Limits, budget=[].append)
    with pytest.raises(formats.ConfigurationRedactionError) as error:
        stream.feed(data)
        stream.finish()
    assert error.value.reason == reason
    assert error.value.__context__ is None
    assert 'closed' in repr(stream)


def test_memory_budget_and_limit_identity():
    with pytest.raises(ValueError, match='limits'):
        Stream([], 'all', limits_type=Limits, budget=[].append, limits=object())
    stream = Stream([], 'all', limits_type=Limits, budget=[].append, limits=Limits(memory_bytes=1))
    with pytest.raises(formats.ConfigurationBudgetError):
        stream.feed(b'x')


class Grammar:
    class Masker:
        open = False

        def __init__(self, dialect, secrets):
            assert dialect == 'sample'
            self.value, = secrets

        def command(self, line):
            return line.replace(self.value, '*'), line.count(self.value)

        text = command


class Masked(formats.MaskingStreamRedactor):
    DIALECT = RULES = 'sample'

    def _preamble(self, line, end):
        return False

    def _end(self, line, end):
        return False

    def _heredoc(self, body):
        return False

    def _complete(self):
        return True


def test_bound_masker_counts_values_and_refuses_device_errors():
    args = dict(grammar=Grammar, limits_type=Limits, budget=[].append)
    stream = Masked(['sentinel'], 'all', **args)
    stream.feed(b'item sentinel sentinel\n')
    content, hidden, count = stream.finish()
    assert list(content.lines()) == [b'item * *\n']
    assert len(hidden) == count == stream.summary()['credential_redactions'] == 2
    with pytest.raises(formats.ConfigurationRefusedError):
        Masked(['sentinel'], 'all', **args).feed(b'% refused\n')
