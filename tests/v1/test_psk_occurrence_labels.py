from netops_helper import configuration as config_host
import json
from unittest import TestCase, mock
from netops.redaction import redact
from netops_core.plugins.ft.disclosure import config_fortios
from netops_helper import configuration as c, engine
from netops_helper.sanitize import redact_response
from test_config_block import enrolled
from test_config_full_engine import STATUS


class PSKLabels(TestCase):
    def test_engine_preserves_occurrence_labels_through_response_and_paging(self):
        c._SNAPSHOTS.clear(); c._DIFFS.clear()
        raw = ('config vpn ipsec phase1-interface\n edit tunnel-a\n set psksecret ENC CANARY-first\nnext\n'
               ' edit tunnel-b\n set psksecret "CANARY-second two"\nnext\nend\n')
        def wire(auth, platform, command, **kwargs):
            if command == 'get system status': return 0, STATUS
            kwargs['stdout_consumer'](raw.encode()); return 0, ''
        # The Helper masks only the value; the ENC prefix of FortiOS ciphertext stays (redaction version 2, 1.0.18).
        helper, _, _ = c.redact(raw, (), 'all', policy=config_fortios.default_policy(configuration=config_host))
        helper = b''.join(helper.lines()).decode()
        self.assertIn('set psksecret ENC <REDACTED:credential#1>\n', helper)
        self.assertIn('set psksecret <REDACTED:credential#2>\n', helper)
        self.assertNotIn('CANARY', helper)

        def pages(limit):
            c._SNAPSHOTS.clear(); c._DIFFS.clear()
            page = first = engine.config_read(enrolled(), 'fortios', 'all', True, redaction='full', limit=limit)
            parts = []
            while True:
                parts.append(page['untrusted_device_output'])
                if page['next_offset'] is None:break
                page = engine.config_read(enrolled(), 'fortios', 'all', True, redaction='full',
                    snapshot_id=first['snapshot_id'], offset=page['next_offset'], limit=limit)
            return first, parts
        with mock.patch.object(engine, 'read_from_device', side_effect=wire), mock.patch.object(engine, 'record'):
            first, parts = pages(43)
            whole, single = pages(48000)
        output = ''.join(parts)
        self.assertGreater(len(parts), 1)
        self.assertEqual(len(single), 1)
        # Paging changes neither the text nor the occurrence labels: the pages join to the one-page answer.
        self.assertEqual(output, single[0])
        self.assertEqual((first['credential_redactions'], whole['credential_redactions']), (2, 2))
        self.assertIn('set psksecret <REDACTED:credential#2>\n', output)
        # The response chain still runs the redaction version 1 floor until the work package W1 switches it: it hides
        # `ENC <label>` whole, never renumbers the other labels. After W1 the Helper form passes unchanged.
        self.assertTrue('    set psksecret ENC <REDACTED:credential#1>\n' in output or
                        '    set psksecret [REDACTED]\n' in output, output)
        self.assertEqual(output.count('<REDACTED:credential#2>'), 1)
        self.assertNotIn('CANARY', output)
        self.assertEqual(output, redact_response(output))
        self.assertEqual(output, redact(output)[0])

    def test_only_complete_canonical_label_is_preserved(self):
        for value in ('<REDACTED:credential#1>CANARY', '<REDACTED:credential#1> CANARY',
                      '<REDACTED:credential#1>\\nCANARY', '"<REDACTED:credential#1> CANARY"',
                      '<REDACTED:credential#0>CANARY', '<redacted:credential#1> CANARY',
                      'ENC CANARY-one CANARY-two'):
            raw = 'set psksecret '+value+'\n'
            for output in (redact(raw)[0], redact_response(raw)):
                self.assertNotIn('CANARY', output)
                self.assertIn('set psksecret ', output)
