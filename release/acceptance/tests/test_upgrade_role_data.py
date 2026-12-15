from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import generate_api_changes as generator
import verify_state as verify
from mcp_support import NOT_ENROLLED, mcp


class UpgradeRoleData(unittest.TestCase):
    def test_unstructured_ssh_error_requires_the_original_and_declared_blocks(self):
        error = {"type": "text", "text": NOT_ENROLLED}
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
