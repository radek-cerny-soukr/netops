"""Keep the historical classification contract and current fixture count separate."""
from pathlib import Path
import json
import re
import unittest
import tomllib

ROOT = Path(__file__).resolve().parents[2]
RELEASED_CAPTURE_COUNTS = {"1.0.13": 1102}


class ClassificationDocumentation(unittest.TestCase):
    def test_fixed_boundaries_are_documented(self):
        current = ('components/netops-helper/docs/tools.md', 'components/netops-helper/docs/normalization.md')
        historical = ('docs/changelog-archive.md', 'release/notes-1.0.7.md')
        catalog = ROOT / 'components/netops-helper/src/netops_helper/query_catalog/junos.py'
        commands = dict(re.findall(
            r'"(log_messages|log_interactive_commands)": Query\("show log [\w-]+ (\| last \d+ \| no-more)"',
            catalog.read_text(),
        ))
        self.assertEqual(set(commands), {'log_messages', 'log_interactive_commands'})

        for document in (*current, *historical):
            text = (ROOT / document).read_text()
            with self.subTest(document=document):
                for term in ('ReDoS', 'permission_denied', 'unsupported', 'not_applicable',
                             'FortiGate-80F', 'FortiADC', 'Ruckus', 'log_messages',
                             'log_interactive_commands', '`truncated` → `ok`',
                             'schema snapshots', 'sequential reads', '1fad86c',
                             'historical', '1023',
                             'coverage.warnings', 'refusal_like_line_in_data',
                             'command', '72', 'transport_error', 'unparsed', 'coverage.complete',
                             'final data line', '1012', 'endpoint_not_seen_on_neighbor_target'):
                    self.assertIn(term, text)
                if document in current:
                    for command in commands.values():
                        self.assertIn(f'`{command}`', text)
                else:
                    self.assertIn('preserving all 200 messages', text)
                    self.assertIn('instead of returning 198', text)
                self.assertRegex(text, r'historical (?:classifier )?matrix covers 1023 texts')
                for obsolete in ('first response line', 'first-line', 'standalone terminal',
                                 'stricter control-output rule', '768 captures'):
                    self.assertNotIn(obsolete, text)

    def test_current_release_notes_give_the_count_when_they_describe_the_classifier(self):
        # During integration the package can still declare the last released version.
        # Its notes describe the released fixture set, even as the working baseline grows.
        version = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']['version']
        document = ROOT / 'release' / f'notes-{version}.md'
        if not document.exists():
            return
        text = document.read_text()
        if 'classifier' not in text.lower():
            return
        expected_count = RELEASED_CAPTURE_COUNTS.get(version)
        if expected_count is None:
            captures = json.loads((ROOT / 'components/netops-helper/tests/fixtures/output_status_baseline.json').read_text())
            expected_count = len(captures)
        self.assertRegex(text, rf'\b{expected_count}\b')

    def test_record_paging_has_a_distinct_continuation_name(self):
        for document in ('components/netops-helper/docs/tools.md',
                         'docs/changelog-archive.md', 'release/notes-1.0.7.md'):
            text = (ROOT / document).read_text()
            with self.subTest(document=document):
                for term in ('has_more', 'next', 'status: "truncated"', '1.0.6'):
                    self.assertIn(term, text)
                self.assertNotIn('`truncated` and `next`', text)


if __name__ == "__main__":
    unittest.main()
