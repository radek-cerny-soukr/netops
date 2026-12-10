import copy
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import generate_api_changes as generator
import verify_state as verify
from test_verify_state_api_changes import mcp


class UpgradeRoleData(unittest.TestCase):
    def test_unstructured_ssh_error_requires_the_original_and_declared_blocks(self):
        error = {"type": "text", "text": "Target is not enrolled"}
        mode = {"type": "text", "text": '{"security_modes":{"admin_gate":"enforce","admin_gate_source":"default"}}'}
        before, after = mcp(), mcp()
        for capture, blocks in ((before, [error]), (after, [error, mode])):
            capture["calls"]["ssh_read_not_enrolled"]["reply"]["result"] = {
                "isError": True, "content": blocks,
            }
        source = HERE / "api-changes-1.0.18-1.0.19.json"
        versions = {"FROM_VERSION": "1.0.18", "TO_VERSION": "1.0.19"}
        items, problems, _ = verify.load_api_changes(source, versions)
        declared = [item for item in items if (item["tool"], item["kind"]) == ("ssh_read", "response")]
        result = verify.compare_mcp(before, after, "1.0.18", "1.0.19", declared, problems)
        self.assertTrue(result[2], result[3])
        blocks = after["calls"]["ssh_read_not_enrolled"]["reply"]["result"]["content"]
        blocks[0] = dict(error, text="Different error")
        self.assertFalse(verify.compare_mcp(before, after, "1.0.18", "1.0.19", declared, problems)[2])
        blocks[0] = error
        blocks[1] = dict(mode, text='{"security_modes":{}}')
        self.assertFalse(verify.compare_mcp(before, after, "1.0.18", "1.0.19", declared, problems)[2])

    def test_elapsed_audit_age_is_dynamic_but_identity_and_findings_are_not(self):
        before, after = mcp(), mcp()
        row = after['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0]
        row['age_hours'] = 1000.0
        result = verify.compare_mcp(before, after, '1.0.6', '1.0.7', [], [])
        self.assertTrue(result[2], result[3])
        for key in ('run_id', 'findings_total'):
            damaged = copy.deepcopy(after)
            damaged['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0][key] = 999
            self.assertFalse(verify.compare_mcp(before, damaged, '1.0.6', '1.0.7', [], [])[2])

    def test_coverage_requires_an_exact_intentional_declaration(self):
        before, after = mcp(), mcp()
        after['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0]['coverage'] = {'complete': True}
        self.assertFalse(verify.compare_mcp(before, after, '1.0.6', '1.0.7', [], [])[2])
        with self.assertRaisesRegex(ValueError, 'no reviewed reason for: audit_status response'):
            generator.generate(before, after, '1.0.6', '1.0.7')
        declaration = generator.generate(before, after, '1.0.6', '1.0.7', {'audit_status response': 'Coverage added.'})
        self.assertEqual([(c['tool'], c['kind'], c['reason']) for c in declaration['changes']],
                         [('audit_status', 'response', 'Coverage added.')])
        self.assertTrue(verify.compare_mcp(before, after, '1.0.6', '1.0.7', declaration['changes'], [])[2])
        after['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0]['coverage']['complete'] = False
        self.assertFalse(verify.compare_mcp(before, after, '1.0.6', '1.0.7', declaration['changes'], [])[2])

    def test_admin_request_identity_and_completion_are_compared(self):
        for field, value in (('change_id', 'b' * 32), ('request_id', 'another-request'), ('status', 'running')):
            before, after = mcp(), mcp()
            after['calls']['admin_status']['reply']['result']['structuredContent'][field] = value
            result = verify.compare_mcp(before, after, '1.0.6', '1.0.7', [], [])
            self.assertFalse(result[2], field)

    def test_missing_roles_cannot_pass_as_identical_empty_replies(self):
        for name in ('audit_status', 'admin_status'):
            missing = mcp()
            del missing['calls'][name]
            result = verify.compare_mcp(missing, missing, '1.0.6', '1.0.7', [], [])
            self.assertFalse(result[2])
            with self.assertRaisesRegex(ValueError, 'missing response'):
                generator.generate(missing, missing, '1.0.6', '1.0.7')

    def test_reasons_come_from_a_reviewed_file_and_a_draft_placeholder_is_refused(self):
        import json
        import tempfile
        before, after = mcp(), mcp()
        after['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0]['coverage'] = {'complete': True}
        draft = generator.generate(before, after, '1.0.6', '1.0.7', draft=True)
        self.assertTrue(draft['changes'][0]['reason'].startswith('TODO(api-review)'))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'api-changes-1.0.6-1.0.7.json'
            path.write_text(json.dumps(draft))
            items, problems, _ = verify.load_api_changes(str(path), {'FROM_VERSION': '1.0.6', 'TO_VERSION': '1.0.7'})
            self.assertEqual(items, [])
            self.assertIn('unreviewed placeholder', problems[0])
            reviewed = dict(draft, changes=[dict(draft['changes'][0], reason='Coverage added.')])
            path.write_text(json.dumps(reviewed))
            again = generator.generate(before, after, '1.0.6', '1.0.7', generator.load_reasons(str(path)))
            self.assertEqual(again, reviewed)
        source = (HERE / 'generate_api_changes.py').read_text()
        self.assertNotIn('1.0.7', source)

    def test_prompts_and_capabilities_are_compared_like_tools(self):
        before, after = mcp(), mcp()
        after['calls']['prompts/list'] = {'http': 200, 'reply': {'result': {'prompts': [
            {'name': 'wifi_client_connectivity', 'description': 'Wi-Fi', 'arguments': [{'name': 'target', 'required': True}]}]}}}
        after['calls']['initialize'] = {'http': 200, 'reply': {'result': {'capabilities': {'prompts': {'listChanged': False}}}}}
        before['calls']['initialize'] = {'http': 200, 'reply': {'result': {'capabilities': {}}}}
        result = verify.compare_mcp(before, after, '1.0.6', '1.0.7', [], [])
        self.assertFalse(result[0])
        self.assertIn('prompt:wifi_client_connectivity added', result[1])
        self.assertIn('mcp:capabilities definition added_keys /prompts', result[1])
        declaration = generator.generate(before, after, '1.0.6', '1.0.7', {
            'prompt:wifi_client_connectivity added': 'New prompt.', 'mcp:capabilities definition': 'Prompts capability.'})
        self.assertTrue(verify.compare_mcp(before, after, '1.0.6', '1.0.7', declaration['changes'], [])[0])
        changed = copy.deepcopy(after)
        changed['calls']['prompts/list']['reply']['result']['prompts'][0]['description'] = 'other'
        self.assertFalse(verify.compare_mcp(after, changed, '1.0.7', '1.0.7', [], [])[0])

    def test_regenerating_a_declaration_into_the_same_file_keeps_its_connection_lines(self):
        import json
        import subprocess
        import tempfile
        before, after = mcp(), mcp()
        after['calls']['audit_status']['reply']['result']['structuredContent']['devices'][0]['coverage'] = {'complete': True}
        connection = [{'from': 'Export the public CA: netops ca', 'to': 'Export the public CA: netops ca -T',
                       'reason': 'The hint runs ca with -T.'}]
        declaration = generator.generate(before, after, '1.0.6', '1.0.7', {'audit_status response': 'Coverage added.'},
                                         connection=connection)
        self.assertEqual(declaration['connection'], connection)
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'from-mcp.json').write_text(json.dumps(before))
            (work / 'to-mcp.json').write_text(json.dumps(after))
            out = work / 'api-changes-1.0.6-1.0.7.json'
            out.write_text(json.dumps(declaration, indent=1) + '\n')
            subprocess.run([sys.executable, '-B', str(HERE / 'generate_api_changes.py'), str(work / 'from-mcp.json'),
                            str(work / 'to-mcp.json'), '--from-version', '1.0.6', '--to-version', '1.0.7',
                            '--reasons', str(out), '--out', str(out)], check=True, cwd=HERE)
            again = json.loads(out.read_text())
            self.assertEqual(again, declaration)
            items, problems, info = verify.load_api_changes(str(out), {'FROM_VERSION': '1.0.6', 'TO_VERSION': '1.0.7'})
            self.assertEqual(problems, [])
            self.assertEqual(info['connection'], connection)
            fresh = work / 'api-changes-new.json'
            subprocess.run([sys.executable, '-B', str(HERE / 'generate_api_changes.py'), str(work / 'from-mcp.json'),
                            str(work / 'to-mcp.json'), '--from-version', '1.0.6', '--to-version', '1.0.7',
                            '--reasons', str(out), '--out', str(fresh)], check=True, cwd=HERE)
            self.assertNotIn('connection', json.loads(fresh.read_text()))


if __name__ == '__main__':
    unittest.main()
