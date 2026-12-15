import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import generate_api_changes as generator
import verify_state as verify
from mcp_support import NOT_ENROLLED, mcp


# API captures are compared independently of how the two instances were started.
VERSIONS = ("1.0.22", "1.0.23")


class RoleData(unittest.TestCase):
    def test_unstructured_refusal_requires_the_error_and_the_declared_block(self):
        before, after = mcp(), mcp()
        error = {"type": "text", "text": NOT_ENROLLED}
        mode = {"type": "text", "text": '{"security_modes":{"admin_gate":"enforce"}}'}
        for capture, blocks in ((before, [error]), (after, [error, mode])):
            capture["calls"]["ssh_read_not_enrolled"]["reply"]["result"] = {
                "isError": True, "content": blocks,
            }
        self.assertFalse(verify.compare_mcp(before, after, *VERSIONS, [], [])[2])
        declaration = generator.generate(before, after, *VERSIONS, {"ssh_read response": "Include the gate mode."})
        changes = declaration["changes"]
        self.assertEqual(len(changes), 1)
        self.assertEqual(set(changes[0]["added_keys"]), {"/1"})
        result = verify.compare_mcp(before, after, *VERSIONS, changes, [])
        self.assertTrue(result[2], result[3])
        reply = after["calls"]["ssh_read_not_enrolled"]["reply"]["result"]
        for blocks in ([dict(error, text="Different error"), mode], [error, dict(mode, text="{}")], [error]):
            with self.subTest(blocks=blocks):
                reply["content"] = blocks
                self.assertFalse(verify.compare_mcp(before, after, *VERSIONS, changes, [])[2])

    def test_elapsed_audit_age_is_dynamic_but_identity_and_findings_are_not(self):
        before, after = mcp(), mcp()
        row = after['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0]
        row['age_hours'] = 1000.0
        result = verify.compare_mcp(before, after, *VERSIONS, [], [])
        self.assertTrue(result[2], result[3])
        for key, value in (('device', 'another-device'), ('run_id', 999), ('findings_total', 999)):
            damaged = copy.deepcopy(after)
            damaged['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0][key] = value
            self.assertFalse(verify.compare_mcp(before, damaged, *VERSIONS, [], [])[2])

    def test_coverage_requires_an_exact_intentional_declaration(self):
        before, after = mcp(), mcp()
        after['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0]['coverage'] = {'complete': True}
        self.assertFalse(verify.compare_mcp(before, after, *VERSIONS, [], [])[2])
        with self.assertRaisesRegex(ValueError, 'no reviewed reason for: audit_status response'):
            generator.generate(before, after, *VERSIONS)
        declaration = generator.generate(before, after, *VERSIONS, {'audit_status response': 'Coverage added.'})
        self.assertEqual([(c['tool'], c['kind'], c['reason']) for c in declaration['changes']],
                         [('audit_status', 'response', 'Coverage added.')])
        self.assertTrue(verify.compare_mcp(before, after, *VERSIONS, declaration['changes'], [])[2])
        after['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0]['coverage']['complete'] = False
        self.assertFalse(verify.compare_mcp(before, after, *VERSIONS, declaration['changes'], [])[2])

    def test_admin_request_identity_and_completion_are_compared(self):
        for field, value in (('change_id', 'b' * 32), ('request_id', 'another-request'), ('status', 'running'),
                             ('result', 'failed')):
            before, after = mcp(), mcp()
            after['calls']['admin_status']['reply']['result']['structuredContent'][field] = value
            result = verify.compare_mcp(before, after, *VERSIONS, [], [])
            self.assertFalse(result[2], field)

    def test_missing_roles_cannot_pass_as_identical_empty_replies(self):
        for name in ('audit_status', 'admin_status'):
            missing = mcp()
            del missing['calls'][name]
            result = verify.compare_mcp(missing, missing, *VERSIONS, [], [])
            self.assertFalse(result[2])
            with self.assertRaisesRegex(ValueError, 'missing response'):
                generator.generate(missing, missing, *VERSIONS)

    def test_reasons_come_from_a_reviewed_file_and_a_draft_placeholder_is_refused(self):
        before, after = mcp(), mcp()
        after['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0]['coverage'] = {'complete': True}
        draft = generator.generate(before, after, *VERSIONS, draft=True)
        self.assertTrue(draft['changes'][0]['reason'].startswith('TODO(api-review)'))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'api-changes.json'
            path.write_text(json.dumps(draft))
            items, problems, _ = verify.load_api_changes(str(path), {'FROM_VERSION': VERSIONS[0], 'TO_VERSION': VERSIONS[1]})
            self.assertEqual(items, [])
            self.assertIn('unreviewed placeholder', problems[0])
            reviewed = dict(draft, changes=[dict(draft['changes'][0], reason='Coverage added.')])
            path.write_text(json.dumps(reviewed))
            again = generator.generate(before, after, *VERSIONS, generator.load_reasons(str(path)))
            self.assertEqual(again, reviewed)
        source = (HERE / 'generate_api_changes.py').read_text()
        self.assertNotIn(VERSIONS[1], source)

    def test_prompts_and_capabilities_are_compared_like_tools(self):
        before, after = mcp(), mcp()
        after['calls']['prompts/list'] = {'http': 200, 'reply': {'result': {'prompts': [
            {'name': 'wifi_client_connectivity', 'description': 'Wi-Fi', 'arguments': [{'name': 'target', 'required': True}]}]}}}
        after['calls']['initialize'] = {'http': 200, 'reply': {'result': {'capabilities': {'prompts': {'listChanged': False}}}}}
        before['calls']['initialize'] = {'http': 200, 'reply': {'result': {'capabilities': {}}}}
        result = verify.compare_mcp(before, after, *VERSIONS, [], [])
        self.assertFalse(result[0])
        self.assertIn('prompt:wifi_client_connectivity added', result[1])
        self.assertIn('mcp:capabilities definition added_keys /prompts', result[1])
        declaration = generator.generate(before, after, *VERSIONS, {
            'prompt:wifi_client_connectivity added': 'New prompt.', 'mcp:capabilities definition': 'Prompts capability.'})
        self.assertTrue(verify.compare_mcp(before, after, *VERSIONS, declaration['changes'], [])[0])
        changed = copy.deepcopy(after)
        changed['calls']['prompts/list']['reply']['result']['prompts'][0]['description'] = 'other'
        self.assertFalse(verify.compare_mcp(after, changed, VERSIONS[1], VERSIONS[1], [], [])[0])


if __name__ == "__main__":
    unittest.main()
