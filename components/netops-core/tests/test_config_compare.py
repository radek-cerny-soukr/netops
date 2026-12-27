"""K/config_compare: line-diff edit script, byte estimates, metadata, filter and strict-view helpers.

The expectations are pinned from the 1.0.23 helper (stored inputs and outputs); nothing imports the helper.
"""

import hashlib
import sys
from array import array
from types import SimpleNamespace

import pytest

from netops_core import config_compare as cc
from netops_core.formats import Content, ContentBuilder

LIST_SLOT = sys.getsizeof([None]) - sys.getsizeof([])
PAIR_BYTES = sys.getsizeof((None, None))


def list_bytes(count):
    return sys.getsizeof([]) + (3 * count + 8) * LIST_SLOT


def script(a, b, head=0, tail=0, budget=lambda staged: None):
    hunks = cc.edit_script(array('i', a), array('i', b), [0], head, tail, budget=budget)
    return [(list(d), list(i)) for d, i in hunks]


@pytest.mark.parametrize('a, b, expected', [
    ([0, 1, 2, 3, 4], [0, 1, 9, 3, 4], [([2], [2])]),
    ([0, 1, 2], [0, 1, 5, 2], [([], [2])]),
    ([0, 1, 2, 3], [0, 3], [([1, 2], [])]),
    ([1, 2, 3, 4, 5, 6, 7], [1, 9, 3, 4, 8, 6, 7, 10], [([1], [1]), ([4], [4]), ([], [7])]),
    ([1, 2], [3, 4, 5], [([0, 1], [0, 1, 2])]),
    ([], [1, 2, 3], [([], [0, 1, 2])]),
    ([1, 2], [], [([0, 1], [])]),
    ([1, 2, 3], [1, 2, 3], []),
    ([1, 2, 3, 4], [4, 3, 2, 1], [([0, 1, 2], []), ([], [1, 2, 3])]),
])
def test_edit_script_pinned(a, b, expected):
    assert script(a, b) == expected


def test_edit_script_offsets_are_relative_to_head():
    assert script([9, 1, 2, 3, 8], [9, 1, 7, 3, 8], 2, 2) == [([0], [0])]
    assert script([9, 1, 3, 8], [9, 1, 7, 3, 8], 2, 2) == [([], [0])]


def test_edit_script_refuses_a_bad_range_and_the_edit_bound():
    with pytest.raises(ValueError, match='invalid line diff range'):
        script([1], [1], 1, 1)
    with pytest.raises(cc.DiffLimitExceeded) as excinfo:
        script(list(range(3001)), [])
    assert str(excinfo.value) == cc.DIFF_LIMIT_EXCEEDED == (
        'configuration diff exceeds its comparison limit (at most 3000 changed lines); output withheld')
    assert isinstance(excinfo.value, ValueError)


def test_edit_script_work_bound_and_budget_refusal(monkeypatch):
    monkeypatch.setattr(cc, 'LINE_DIFF_MAX_WORK', 5)
    with pytest.raises(cc.DiffLimitExceeded):
        script(list(range(50)), list(range(100, 150)))
    monkeypatch.undo()

    class Refused(Exception):
        pass

    def budget(staged):
        raise Refused(staged)
    with pytest.raises(Refused):
        script([1, 2, 3], [1, 9, 3], budget=budget)
    # the budget sees the charged bytes: a pure insertion charges its retained hunk
    seen = []
    charged = [100]
    cc.edit_script(array('i', []), array('i', [1]), charged, budget=seen.append)
    retained = list_bytes(1) + PAIR_BYTES + 2 * sys.getsizeof(range(0))
    assert seen == [100 + retained] and charged == [100 + retained]


def test_byte_estimates_pinned():
    integers = array('i')
    assert cc.diff_list_bytes(5) == list_bytes(5)
    assert cc.diff_array_bytes(5) == sys.getsizeof(integers) + (5 + 8) * integers.itemsize
    # Three hunks reserve six inner lists plus two spare lists, three pairs and three indexes.
    expected = list_bytes(3) + 8 * list_bytes(0) + 3 * (PAIR_BYTES + 3 * LIST_SLOT + 28)
    assert cc.diff_hunk_bytes(3, 28) == expected
    assert cc.DIFF_BUDGET_EXCEEDED == 'configuration diff exceeds its memory budget; output withheld'
    assert (cc.LINE_DIFF_MAX_EDITS, cc.LINE_DIFF_MAX_WORK) == (3000, 20_000_000)


def test_snapshot_metadata_lists_tuples():
    snapshot = SimpleNamespace(metadata=(('a', 1), ('b', ('x', 'y'))))
    assert cc.snapshot_metadata(snapshot) == {'a': 1, 'b': ['x', 'y']}


def full(profile='full', metadata=(('config_scope', 'all'),), include_defaults=False):
    return SimpleNamespace(profile=profile, metadata=metadata, include_defaults=include_defaults)


def test_check_full_snapshot():
    value = full()
    assert cc.check_full_snapshot(value, False, 'minimal') is value
    for bad, include in ((full('minimal'), False), (full(metadata=()), False), (value, 0), (value, True)):
        with pytest.raises(ValueError, match='configuration snapshot capture options mismatch'):
            cc.check_full_snapshot(bad, include, 'minimal')


def test_filter_arguments():
    cc.filter_arguments()
    cc.filter_arguments('abc', 10, 'a' * 64, 'b' * 64)
    for args, text in ((('',), 'invalid configuration filter'), (('x' * 65,), 'invalid configuration filter'),
                       (('é',), 'invalid configuration filter'), ((None, 1), 'invalid configuration filter context'),
                       (('a', 11), 'invalid configuration filter context'),
                       (('a', True), 'invalid configuration filter context'),
                       (('a', 0, 'A' * 64), 'invalid configuration filter fingerprint'),
                       (('a', 0, None, 'a' * 63), 'invalid configuration filter fingerprint')):
        with pytest.raises(ValueError, match=text):
            cc.filter_arguments(*args)


def test_filter_digest_pinned():
    key = b'k' * 32
    snapshot = 'cfg_' + 'a' * 32
    plain = cc.filter_digest(key, snapshot, 'x', 2)
    assert plain != cc.filter_digest(key, snapshot, 'x', 2, 'strict')
    assert plain != cc.filter_digest(b'j' * 32, snapshot, 'x', 2)
    assert plain == 'a0dd0adc980542079236587771a8e733958e66bc949bf5e81f9398520c7d6aec'
    assert cc.filter_digest(key, snapshot, 'x', 2, 'strict') == (
        'aa0ce86b175472bd776c2105669828ad2e722441748e8351c35a01bc7eee62c0')


def content(text):
    builder = ContentBuilder(1 << 20, serialized_markers=False)
    builder.add(text)
    return builder.finish()


def test_filtered_content_context_and_counts():
    text = content(''.join('line %d\n' % n for n in range(10)))
    budgets = []

    def respond(done, secrets, profile):
        respond.seen = (secrets, profile)
        assert done.page(0, 1000)[0] == 'line 3\nline 4\nline 5\n'
        return content('line 3\nline ***\nline 5\n')
    out, total, matched = cc.filtered_content(text, 'line 4', 1, True, ('s',), profile='p',
                                              budget=budgets.append, respond=respond)
    assert out.page(0, 1000)[0] == 'line 3\nline ***\nline 5\n'
    assert (total, matched) == (10, 1) and respond.seen == (('s',), 'p') and budgets
    out, total, matched = cc.filtered_content(text, 'line', 0, budget=budgets.append,
                                              respond=lambda done, secrets, profile: done)
    assert (total, matched, out.total) == (10, 10, len(text.page(0, 1000)[0]))
    assert cc.filtered_content(text, None, 0, budget=None, respond=None) == (text, 0, None)
    with pytest.raises(ValueError, match='invalid configuration filter'):
        cc.filtered_content(text, '', 0, budget=budgets.append, respond=respond)


def test_filtered_content_keeps_the_forbidden_marker_check():
    text = content('-----BEGIN KEY\n')
    with pytest.raises(ValueError, match='redaction could not be verified'):
        cc.filtered_content(text, 'KEY', 0, True, budget=lambda staged: None, respond=lambda *a: a[0])
    out, total, matched = cc.filtered_content(text, 'KEY', 0, False, budget=lambda staged: None,
                                              respond=lambda *a: a[0])
    assert (total, matched) == (1, 1)


def test_filtered_content_refuses_by_budget_and_closes():
    text = content('a\nb\n')

    class Refused(Exception):
        pass

    def budget(staged):
        raise Refused
    with pytest.raises(Refused):
        cc.filtered_content(text, 'a', 0, budget=budget, respond=lambda *a: a[0])


def test_strict_content_and_view():
    stored = cc.strict_content('abc\ndef\n')
    assert isinstance(stored, Content) and stored.total == 8
    assert stored.sha256 == hashlib.sha256(b'abc\ndef\n').hexdigest()
    assert cc.strict_content('x ENC y\n').total == 8   # a strict view is not checked for serialized markers
    with pytest.raises(UnicodeEncodeError):
        cc.strict_content('é')
    view = cc.StrictView(('scope',), 1.0, 'a' * 64, 'layer', stored, (('f', 1),))
    base = view.memory_bytes
    assert base >= stored.memory_bytes + 1024
    other = cc.StrictView(('scope',), 1.0, 'a' * 64, 'layer', stored, (), (('d', stored, 1, 1)))
    assert other.memory_bytes == other.text.memory_bytes + sys.getsizeof(other) + 1024 + stored.memory_bytes
    with pytest.raises(Exception):
        view.layer = 'x'
