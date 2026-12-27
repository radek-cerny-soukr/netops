"""Compare strict Junos disclosure with the released allowlist over the same captures."""

from pathlib import Path

import pytest

from netops_core.disclosure_strict import markers, project
from netops_core.disclosure_strict.projection import split_lines
from netops_core.plugins.ju.read.config_junos_adapter import compare_lines

CAPTURES = (Path(__file__).resolve().parents[2] / 'netops-helper' / 'tests' / 'fixtures' / 'real'
            / 'juniper_junos_els' / 'junos_config_vjunosswitch_26.2R1.7')
GOLDEN = Path(__file__).parent / 'fixtures' / 'disclosure-strict' / 'junos'
PLATFORMS = ('juniper_junos', 'juniper_junos_els')
MARKER = markers.JUNOS_MARKER


def _standard(name, kind):
    raw = (CAPTURES / name).read_bytes()
    if kind == 'diff':
        lines, _ = compare_lines(raw.decode())
        return ''.join(line + '\n' for line in lines)
    from netops_helper.engine import _ios_family_redactor

    capture = _ios_family_redactor('juniper_junos')((), 'all')
    try:
        capture.feed(raw)
        content, _, _ = capture.finish()
        return content.page(0, content.total)[0]
    finally:
        capture.close()


def _assert_subset(platform, standard, result):
    assert result.coverage == 'allowlist'
    assert result.dropped == ()
    src, dest = split_lines(standard), split_lines(result.text)
    assert len(src) == len(dest) == len(result.provenance)
    for i, ((before, before_end), (after, after_end), provenance) in enumerate(zip(src, dest, result.provenance)):
        assert provenance.source == (i, i + 1)
        assert after_end == before_end
        if provenance.kind == 'same':
            assert after == before
        else:
            assert provenance.kind == 'marker'
            assert after in markers.marker_lines(platform) or (after == before and markers.is_placeholder_line(after))
            if after in ('+ ' + MARKER, '- ' + MARKER):
                assert after[0] == before[0]


@pytest.mark.parametrize('platform', PLATFORMS)
@pytest.mark.parametrize(('kind', 'name'), [
    ('config', 'config_display_set_admin.out'),
    ('diff', 'compare_rollback_4_admin.out'),
    ('diff', 'compare_rollback_1_admin.out'),
    ('diff', 'compare_candidate_description_admin.out'),
])
def test_port_check(platform, kind, name):
    standard = _standard(name, kind)
    golden = (GOLDEN / name).read_bytes().decode()
    result = project(platform, kind, standard)
    _assert_subset(platform, standard, result)
    assert result.refused is None
    assert len(split_lines(result.text)) == len(split_lines(golden))
    for (before, _), (legacy, legacy_end), (actual, actual_end) in zip(
        split_lines(standard), split_lines(golden), split_lines(result.text)
    ):
        if markers.contains_placeholder(before):
            assert actual in markers.marker_lines(platform) or markers.is_placeholder_line(actual)
        else:
            assert (actual, actual_end) == (legacy, legacy_end)
    assert project(platform, kind, result.text).text == result.text
    assert project(platform, kind, golden).text == golden
    if kind == 'config':
        assert 'set system root-authentication' in standard
        assert 'root-authentication' not in result.text


def test_display_set_matches_whole_paths_and_legacy_secret_checks():
    standard = '\r\n'.join([
        '',
        'set version 26.2R1.7',
        'set system login user demo full-name "Demo \\"User\\" Name"',
        'set system login user demo full-name Demo User',
        'set system login user demo authentication ssh-ed25519 not-an-account-value',
        'set system root-authentication no-public-keys',
        'deactivate interfaces ge-0/0/1',
        'set interfaces ge-0/0/1 description "lab auth service"',
        'set interfaces ge-0/0/1 description "lab AUTH service"',
        'set interfaces ge-0/0/1 description "lab author service"',
        'set interfaces ge-0/0/1 description "lab $1$CANARY"',
        'set interfaces ge-0/0/1 description "lab 7 0005"',
        'set interfaces ge-0/0/1 description "lab ENC service"',
        'set interfaces ge-0/0/1 description "lab <REDACTED:credential#1> service"',
        '<REDACTED>',
    ])
    lines = [line for line, _ in split_lines(standard)]
    kept = {0, 1, 2, 6, 9, 14}
    result = project(PLATFORMS[0], 'config', standard)
    _assert_subset(PLATFORMS[0], standard, result)
    assert result.text == '\r\n'.join(line if i in kept else MARKER for i, line in enumerate(lines))
    assert project(PLATFORMS[0], 'config', result.text).text == result.text


@pytest.mark.parametrize('standard', [
    'set system host-name demo\n',
    'set version 26.2R1.7\nset system host-name demo\nset interfaces ge-0/0/1 description "unclosed\n',
    'set version <REDACTED>\nset system host-name demo\n',
    'set version 26.2R1.7\nset system /* ACCESS-DENIED */;\n',
])
def test_display_set_refuses_unverifiable_streams(standard):
    result = project(PLATFORMS[0], 'config', standard)
    _assert_subset(PLATFORMS[0], standard, result)
    assert result.refused
    assert set(result.text.splitlines()) == {MARKER}
    assert project(PLATFORMS[0], 'config', result.text).text == result.text


def test_comparison_keeps_diff_signs_and_public_siblings():
    standard = (
        '[edit system root-authentication]\n'
        '-  encrypted-password "<REDACTED>"; ## SECRET-DATA\n'
        '+  encrypted-password "<REDACTED>"; ## SECRET-DATA\n'
        '[edit system login user demo]\n'
        '+  full-name "Demo User";\n'
        '+  class read-only;\n'
        '[edit system syslog]\n'
        '+  protect: host 192.0.2.10 {\n'
        '+      file secret-events {\n'
        '+          any notice;\n'
        '+      }\n'
        '+      facility-override local7;\n'
        '+      inactive: source-address 192.0.2.11;\n'
        '+  }\n'
        '[edit system name-server <REDACTED>]\n'
        '+  routing-instance management;\n'
        '[edit protocols ospf]\n'
        '-  # opaque comment\n'
        '+  export [ direct static ];\n'
    )
    expected = standard.splitlines()
    for i in (1, 2, 8, 15, 17):
        expected[i] = expected[i][0] + ' ' + MARKER
    expected[14] = MARKER
    result = project(PLATFORMS[1], 'diff', standard)
    _assert_subset(PLATFORMS[1], standard, result)
    assert result.text == '\n'.join(expected) + '\n'
    assert project(PLATFORMS[1], 'diff', result.text).text == result.text


def test_comparison_hides_a_leaf_when_its_allowlist_path_would_be_lost():
    standard = (
        '[edit system login]\n'
        '+  user demo {\n'
        '+      uid 2001;\n'
        '+  }\n'
        '[edit system login user demo]\n'
        '+  uid 2001;\n'
    )
    expected = ['[edit system login]', '+ ' + MARKER, '+ ' + MARKER, '+  }',
                '[edit system login user demo]', '+  uid 2001;']
    result = project(PLATFORMS[0], 'diff', standard)
    _assert_subset(PLATFORMS[0], standard, result)
    assert result.text == '\n'.join(expected) + '\n'
    assert project(PLATFORMS[0], 'diff', result.text).text == result.text


def test_junos_configuration_query_has_no_allowlist():
    result = project(PLATFORMS[0], 'ssh_read', 'set version 26.2R1.7\nset system host-name demo\n')
    assert result.coverage == 'none'
    assert result.text == f'{MARKER}\n{MARKER}\n'
