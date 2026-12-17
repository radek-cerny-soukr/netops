"""P/ft config_compare: FortiOS/FortiADC credential-marker line diff, comparability identity, capture metadata.

Expectations are pinned from the 1.0.23 helper; nothing imports the helper.
"""

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.formats import ContentBuilder

ft = importlib.import_module('netops_core.plugins.ft.read.config_compare')
MINIMAL = 'fortios-minimal-4'
IDENTITY_KEYS = frozenset(('config_scope', 'identity_scope_verified'))


def content(text, markers=False):
    builder = ContentBuilder(1 << 20, serialized_markers=markers)
    builder.add(text)
    return builder.finish()


def diff(left, right, normalize=False, budget=lambda staged: None):
    out = ContentBuilder(1 << 20, serialized_markers=False)
    changed = SimpleNamespace(memory_bytes=0)
    ft.line_diff(content(left), content(right), out, changed, normalize, budget=budget)
    return out.finish().page(0, 100000)[0]


def test_line_diff_plain():
    assert diff('a\nb\nc\n', 'a\nx\nc\n') == '--- base\n+++ other\n-b\n+x\n'
    assert diff('a\nb\n', 'a\nb\nc') == '--- base\n+++ other\n+c\n'
    assert diff('a\nb\n', 'b\n') == '--- base\n+++ other\n-a\n'
    assert diff('a\n', 'a\n') == '--- base\n+++ other\n'


def test_line_diff_credential_numbers_are_ignored_but_real_lines_written():
    left = 'set a 1\nset password <REDACTED:credential#1>\nset b 2\n'
    right = 'set a 1\nset x 0\nset password <REDACTED:credential#2>\nset b 2\n'
    assert diff(left, right, True) == '--- base\n+++ other\n+set x 0\n'
    # without normalization the renumbered marker is a changed line
    assert diff(left, right) == ('--- base\n+++ other\n-set password <REDACTED:credential#1>\n'
                                 '+set x 0\n+set password <REDACTED:credential#2>\n')
    removed = 'set a 1\nset p <REDACTED:credential#7>\n'
    assert diff(removed, 'set a 1\n', True) == '--- base\n+++ other\n-set p <REDACTED:credential#7>\n'


def test_line_ids_share_ids_and_charge_the_budget():
    ids, lines, charged, seen = {}, [], [0], []
    originals = {}
    sequence = ft.line_ids(content('a\nk <REDACTED:credential#3>\na\n'), ids, lines, charged, originals,
                           budget=seen.append)
    assert list(sequence) == [0, 1, 0]
    assert lines == [b'a\n', b'k <REDACTED:credential>\n'] and originals == {1: b'k <REDACTED:credential#3>\n'}
    assert charged[0] > 0 and seen and seen[-1] == charged[0]


def test_line_diff_budget_refusal_propagates():
    class Refused(Exception):
        pass

    def budget(staged):
        raise Refused
    with pytest.raises(Refused):
        diff('a\n', 'b\n', budget=budget)


def snap(profile, metadata=None, section='s', defaults=False):
    items = (('config_scope', 'all'), ('credential_redactions', 2), ('identity_scope_verified', True),
             ('visibility_limitations', ('system', 'requested-section-only', 'user')))
    return SimpleNamespace(metadata=items if metadata is None else metadata, section=section,
                           firmware=('FGT', '7.4', '1'), profile=profile, include_defaults=defaults)


def test_comparable_identity_pinned():
    assert ft.comparable_identity(snap(MINIMAL), 'fortios', IDENTITY_KEYS, MINIMAL) == (
        's', ('FGT', '7.4', '1'), MINIMAL, False,
        (('config_scope', 'all'), ('credential_redactions', 2), ('identity_scope_verified', True),
         ('visibility_limitations', ('system', 'requested-section-only', 'user'))))
    # full profile: credential_redactions is not part of the identity
    assert ft.comparable_identity(snap('fortios-full-x', defaults=True), 'fortios', IDENTITY_KEYS, MINIMAL) == (
        's', ('FGT', '7.4', '1'), 'fortios-full-x', True,
        (('config_scope', 'all'), ('identity_scope_verified', True),
         ('visibility_limitations', ('system', 'requested-section-only', 'user'))))
    # FortiADC: identity keys plus the account visibility without the non-account limitations
    assert ft.comparable_identity(snap(MINIMAL), 'fortiadc', IDENTITY_KEYS, MINIMAL) == (
        's', ('FGT', '7.4', '1'), MINIMAL, False,
        (('config_scope', 'all'), ('identity_scope_verified', True)), ('system', 'user'))


def test_comparable_identity_other_platforms_are_the_roles():
    assert ft.comparable_identity(snap(MINIMAL), 'cisco_ios', IDENTITY_KEYS, MINIMAL) is None


def test_comparable_identity_fortiadc_without_limitations():
    value = ft.comparable_identity(snap(MINIMAL, (('config_scope', 'all'),)), 'fortiadc', IDENTITY_KEYS, MINIMAL)
    assert value[-1] == ()


GOOD = {'config_scope': 'all', 'configuration_complete': False, 'visibility_limitations': ['system', 'log'],
        'unverified_fields': ['a'], 'credential_redactions': 3}


def test_capture_metadata_pinned():
    assert ft.capture_metadata(None) == ()
    assert ft.capture_metadata(GOOD) == (
        ('config_scope', 'all'), ('configuration_complete', False), ('credential_redactions', 3),
        ('unverified_fields', ('a',)), ('visibility_limitations', ('system', 'log')))


@pytest.mark.parametrize('change, message', [
    ({'config_scope': 'x'}, 'invalid configuration visibility metadata'),
    ({'configuration_complete': True}, 'invalid configuration visibility metadata'),
    ({'visibility_limitations': ['bogus']}, 'invalid configuration visibility metadata'),
    ({'comparison_view': 'x'}, 'invalid configuration capture view'),
    ({'unverified_count': -1}, 'invalid configuration visibility metadata'),
    ({'unverified_truncated': 1}, 'invalid configuration visibility metadata'),
    ({'unverified_fields': ['a\n']}, 'invalid configuration visibility metadata'),
    ({'identity_scope_verified': 1}, 'invalid configuration visibility metadata'),
    ({'extra': 1}, 'invalid configuration visibility metadata'),
])
def test_capture_metadata_refusals(change, message):
    with pytest.raises(ValueError) as excinfo:
        ft.capture_metadata({**GOOD, **change})
    assert str(excinfo.value) == message
    with pytest.raises(ValueError):
        ft.capture_metadata([])


def test_plugin_imports_only_its_own_modules_and_core_contracts():
    tree = ast.parse(Path(ft.__file__).read_text())
    names = {n.module if isinstance(n, ast.ImportFrom) else a.name
             for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
             for a in (n.names if isinstance(n, ast.Import) else [n])}
    assert all(n.split('.')[0] in {'__future__', 're', 'sys', 'array', 'netops_core'} for n in names)
    assert not any(n.startswith(('netops_helper', 'netops_admin', 'netops_auditor')) for n in names)
