import importlib.util
import json
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ReleaseVersion(unittest.TestCase):
    def test_product_build_and_candidate_use_one_version(self):
        version = re.search(r'__version__ = "([^"]+)"', (ROOT / 'src/netops/__init__.py').read_text())[1]
        self.assertEqual(tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']['version'], version)
        dockerfile = (ROOT / 'Dockerfile').read_text()
        self.assertIn(f'org.opencontainers.image.version="{version}"', dockerfile)
        self.assertIn(f'/dist/netops-{version}-py3-none-any.whl', dockerfile)
        workflow = (ROOT / '.github/workflows/candidate.yml').read_text()
        self.assertRegex(workflow, rf'(?m)^  VERSION: {re.escape(version)}$')
        self.assertTrue((ROOT / f'release/notes-{version}.md').is_file())
        self.assertIn(f'(release/notes-{version}.md)', (ROOT / 'README.md').read_text())

    def test_current_transfer_matches_the_product_and_published_manifest(self):
        spec = importlib.util.spec_from_file_location('release_report_gate', ROOT / 'release/report_gate.py')
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        pair = gate.transfer_pair()
        version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        self.assertEqual(pair.target, version)
        fixtures = ROOT / "release/tests/fixtures"
        order = [item["version"] for item in json.loads((fixtures / "transfer-order.json").read_text())]
        self.assertGreater(order.index(version), 0)
        previous = order[order.index(version) - 1]
        manifest = json.loads((fixtures / f"release-{previous}/netops-{previous}-manifest.json").read_text())
        image = manifest["image"]
        self.assertEqual(pair.source, (previous, manifest["source"]["commit"], image["name"] + "@" + image["index_digest"]))
        self.assertEqual(pair.amd64, image["name"] + "@" + image["platforms"]["amd64"]["digest"])

    def test_historical_upgrade_declaration_retains_the_captured_changes(self):
        here = ROOT / 'release/acceptance'
        spec = importlib.util.spec_from_file_location('release_verify_version', here / 'verify_state.py')
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        path = here / 'api-changes-1.0.11-1.0.12.json'
        self.assertTrue(path.is_file(), f'{path.name} is missing: declare the MCP API changes of 1.0.11 -> 1.0.12')
        items, problems, info = verify.load_api_changes(path, {'FROM_VERSION': '1.0.11', 'TO_VERSION': '1.0.12'})
        self.assertEqual(problems, [])
        # The lab MCP capture of released 1.0.11 and the 1.0.12 build (tasks 722 and 724) pins
        # every declared (tool, kind) item and its changed_keys.
        self.assertEqual(sorted((item['tool'], item['kind']) for item in items), [
            ('admin_apply', 'definition'),
            ('admin_doctor', 'definition'),
            ('admin_preview', 'definition'),
            ('admin_schema_apply', 'definition'),
            ('admin_status', 'definition'),
            ('admin_status', 'response'),
            ('admin_unblock', 'added'),
            ('admin_unblock_preview', 'added'),
            ('admin_undo', 'added'),
            ('admin_undo_preview', 'definition'),
            ('config_diff', 'definition'),
            ('config_read', 'definition'),
            ('firewall_policy_hits', 'added'),
            ('fortios_diagnostics', 'definition'),
            ('fortiswitch_overview', 'added'),
            ('locate_endpoint', 'definition'),
            ('read_query_catalog', 'response'),
            ('ssh_read', 'definition'),
            ('switch_read', 'definition'),
            ('triage_flow', 'definition'),
            ('triage_health', 'definition'),
            ('triage_nxos_path', 'added'),
            ('triage_port', 'added'),
            ('triage_routing', 'definition'),
            ('vpc_compare', 'added'),
            ('wifi_triage', 'definition'),
        ])
        self.assertEqual({
            (item['tool'], item['kind']): sorted(item['changed_keys'])
            for item in items if item.get('changed_keys')
        }, {
            ('admin_apply', 'definition'): ['/description'],
            ('admin_doctor', 'definition'): ['/description'],
            ('admin_preview', 'definition'): ['/description'],
            ('admin_schema_apply', 'definition'): ['/description'],
            ('admin_status', 'definition'): ['/description'],
            ('admin_undo_preview', 'definition'): ['/description'],
            ('config_diff', 'definition'): ['/description'],
            ('config_read', 'definition'): ['/description'],
            ('fortios_diagnostics', 'definition'): [
                '/description',
                '/inputSchema/properties/count/description',
                '/inputSchema/properties/max_bytes/description',
                '/inputSchema/properties/timeout/description',
            ],
            ('locate_endpoint', 'definition'): ['/description'],
            ('read_query_catalog', 'response'): [
                '/catalog_sha256',
                '/query_metadata/cisco_ios/arp_table/description',
                '/query_metadata/cisco_ios/cdp_neighbors/description',
                '/query_metadata/cisco_ios/ipv6_neighbors/description',
                '/query_metadata/cisco_ios/lldp_neighbors/description',
                '/query_metadata/cisco_ios/mac_table/description',
                '/query_metadata/cisco_ios/ntp_associations/description',
                '/query_metadata/cisco_nxos/interface_transceiver/parameters/interface/kind',
                '/query_metadata/cisco_nxos/log_messages/description',
                '/query_metadata/cisco_nxos/ntp_associations/description',
                '/query_metadata/cisco_xe/arp_table/description',
                '/query_metadata/cisco_xe/cdp_neighbors/description',
                '/query_metadata/cisco_xe/hsrp_summary/description',
                '/query_metadata/cisco_xe/ipv6_neighbors/description',
                '/query_metadata/cisco_xe/lacp_neighbors/description',
                '/query_metadata/cisco_xe/lldp_neighbors/description',
                '/query_metadata/cisco_xe/mac_table/description',
                '/query_metadata/cisco_xe/ntp_associations/description',
                '/query_metadata/cisco_xe/stp_root/description',
                '/query_metadata/extreme_exos/access_list_counters/description',
                '/query_metadata/extreme_exos/arp_table/description',
                '/query_metadata/extreme_exos/ipv6_neighbors/description',
                '/query_metadata/extreme_exos/lldp_neighbors/description',
                '/query_metadata/extreme_exos/lldp_neighbors_detail/description',
                '/query_metadata/extreme_exos/mac_table/description',
                '/query_metadata/ruckus_unleashed/access_points/description',
                '/total',
            ],
            ('ssh_read', 'definition'): ['/description'],
            ('switch_read', 'definition'): [
                '/description',
                '/inputSchema/properties/table/enum',
            ],
            ('triage_flow', 'definition'): ['/description'],
            ('triage_health', 'definition'): ['/description'],
            ('triage_routing', 'definition'): ['/description'],
            ('wifi_triage', 'definition'): ['/description'],
        })
        self.assertEqual(info['file'], path.name)

    def test_historical_upgrade_declaration_1_0_13_stays_valid(self):
        here = ROOT / 'release/acceptance'
        spec = importlib.util.spec_from_file_location('release_verify_version', here / 'verify_state.py')
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        path = here / 'api-changes-1.0.12-1.0.13.json'
        self.assertTrue(path.is_file(), path.name)
        items, problems, info = verify.load_api_changes(path, {'FROM_VERSION': '1.0.12', 'TO_VERSION': '1.0.13'})
        self.assertEqual(problems, [])
        self.assertIn(('network_overview', 'added'), {(item['tool'], item['kind']) for item in items})
        self.assertEqual(info['file'], path.name)

    def test_historical_upgrade_declaration_1_0_16_stays_valid(self):
        here = ROOT / 'release/acceptance'
        spec = importlib.util.spec_from_file_location('release_verify_version', here / 'verify_state.py')
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        path = here / 'api-changes-1.0.15-1.0.16.json'
        self.assertTrue(path.is_file(), path.name)
        items, problems, info = verify.load_api_changes(path, {'FROM_VERSION': '1.0.15', 'TO_VERSION': '1.0.16'})
        self.assertEqual(problems, [])
        self.assertIn(('admin_submit', 'added'), {(item['tool'], item['kind']) for item in items})
        self.assertEqual(info['file'], path.name)

    def test_historical_upgrade_declaration_1_0_17_stays_valid(self):
        here = ROOT / 'release/acceptance'
        spec = importlib.util.spec_from_file_location('release_verify_version', here / 'verify_state.py')
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        path = here / 'api-changes-1.0.16-1.0.17.json'
        self.assertTrue(path.is_file(), path.name)
        _, problems, info = verify.load_api_changes(path, {'FROM_VERSION': '1.0.16', 'TO_VERSION': '1.0.17'})
        self.assertEqual(problems, [])
        self.assertEqual(info['file'], path.name)

    def test_transfer_environment_selects_the_candidate_without_a_source_volume(self):
        env = (ROOT / 'release/acceptance/release.env').read_text()
        version = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']['version']
        self.assertIn(f'TO_IMAGE=netops-candidate:{version}', env.splitlines())
        self.assertEqual(set(re.findall(r'(?m)^(\w+)=', env)), {'TO_IMAGE', 'DOCKER'})

    def test_historical_transfer_declaration(self):
        here = ROOT / 'release/acceptance'
        spec = importlib.util.spec_from_file_location('release_verify_version', here / 'verify_state.py')
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        path = here / 'api-changes-1.0.22-1.0.23.json'
        _, problems, info = verify.load_api_changes(path, {'FROM_VERSION': '1.0.22', 'TO_VERSION': '1.0.23'})
        self.assertEqual(problems, [])
        self.assertEqual(info['file'], path.name)


if __name__ == '__main__':
    unittest.main()
