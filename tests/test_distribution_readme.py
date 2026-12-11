import ast
import re
import sys
import unittest
from pathlib import Path

from release import api_compare


ROOT = Path(__file__).resolve().parents[1]
OPTION_TOPICS = {
    "NETOPS_IMAGE": r"signed image digest",
    "NETOPS_BIND_IP": r"host address",
    "NETOPS_PORT": r"(?:host|HTTPS) port",
    "NETOPS_SERVER_NAME": r"DNS name",
    "NETOPS_CPUS": r"CPU quota",
    "NETOPS_MEMORY": r"memory limit",
    "NETOPS_FORTIADC_BACKUP_KEY_FILE": r"container path.*\bkey\b",
}


class DistributionReadmeTest(unittest.TestCase):
    def test_install_environment_matches_compose_and_quickstart(self):
        self.check_install_environment((ROOT / "env.example").read_text(),
                                       (ROOT / "docs/quickstart-1.0.md").read_text())

    def check_install_environment(self, template, guide):
        compose = (ROOT / "compose.yaml").read_text()
        configure = guide.split("## 6. Configure .env\n", 1)[1].split("\n## 7.", 1)[0]
        template_options = re.findall(r"(?m)^(# )?(NETOPS_\w+)=(.*)$", template)
        documented = re.findall(r"(?m)^- `(NETOPS_\w+)` \(([^\n)]+)\)\. (\S.*)$", configure)
        descriptions = {name: (setting, description) for name, setting, description in documented}
        compose_options = re.findall(r"\$\{(NETOPS_\w+)\s*:([?-])([^}\n]*)\}", compose)
        self.assertCountEqual([name for _, name, _ in template_options], OPTION_TOPICS.keys())
        self.assertCountEqual([name for name, _, _ in documented], OPTION_TOPICS.keys())
        self.assertEqual({name for _, name, _ in template_options}, {name for name, _, _ in compose_options})
        self.assertEqual(len(compose_options), len(re.findall(r"\$\{NETOPS_", compose)))

        # Every option has exactly one description directly above its template value.
        lines = template.splitlines()
        self.assertEqual(len(lines), 2 * len(template_options))
        for index, (commented, name, value) in enumerate(template_options):
            comment = lines[index * 2]
            setting, description = descriptions[name]
            topic = re.compile(OPTION_TOPICS[name], re.IGNORECASE)
            self.assertRegex(comment, r"^# (?!NETOPS_)[A-Z].*\.$", name)
            self.assertRegex(comment, topic, f"{name} template description")
            self.assertRegex(description, topic, f"{name} quickstart description")
            self.assertEqual(lines[index * 2 + 1], f"{commented}{name}={value}")
            definitions = {(operator, text) for variable, operator, text in compose_options
                           if variable == name}
            self.assertEqual(len(definitions), 1, name)
            operator, text = definitions.pop()
            if operator == "-":
                self.assertEqual(commented, "# ", name)
                self.assertEqual(value, text, name)
                expected = f"default `{value}`" if value else "default empty"
            else:
                self.assertEqual(commented, "", name)
                self.assertIn(name, text)
                expected = "required" if value.startswith("replace-me-with-") else f"required, example `{value}`"
            self.assertEqual(setting, expected, name)

        values = {name: value for _, name, value in template_options}
        localhost = configure.split("**MCP client on the same host.**", 1)[1].split("\n**", 1)[0]
        for name, value in {"NETOPS_BIND_IP": "127.0.0.1", "NETOPS_SERVER_NAME": "localhost"}.items():
            self.assertIn(f"`{name}={value}`", localhost)
            self.assertIn(f"s/^{name}=.*/{name}={value}/", localhost)
        port = values["NETOPS_PORT"]
        self.assertIn(f"`NETOPS_PORT={port}`", localhost)
        for name in ("NETOPS_PORT", "NETOPS_MEMORY"):
            examples = re.findall(rf"\b{name}=([\w.]+)", configure)
            self.assertTrue(all(example == values[name] for example in examples), f"{name} examples: {examples}")
        # A one-CPU host is the documented override of the default quota.
        cpu_examples = re.findall(r"\bNETOPS_CPUS=([\w.]+)", configure)
        self.assertTrue(set(cpu_examples) <= {"1", values["NETOPS_CPUS"]}, cpu_examples)

        urls = re.findall(r"https://localhost(?::(\d+))?/mcp\b", guide)
        self.assertIn(f"`https://localhost:{port}/mcp`", localhost)
        self.assertTrue(all(url_port == port for url_port in urls), f"localhost URL ports: {urls}")
        firewall_ports = re.findall(r"--add-port=(\d+)/tcp\b", configure)
        self.assertEqual(firewall_ports, [port])

    def test_cpu_quota_is_documented_independently_of_gateway_concurrency(self):
        self.check_cpu_quota((ROOT / "docs/quickstart-1.0.md").read_text())

    def check_cpu_quota(self, guide):
        ceiling = re.search(r"(?m)^MAX_CONCURRENT_REQUESTS = (\d+)$",
                            (ROOT / "src/netops/gateway.py").read_text())[1]
        statement = f"The gateway admits up to {ceiling} concurrent requests independently of the CPU quota."
        blocks = [" ".join(block.split()) for block in re.split(r"\n\s*\n|\n(?=- )", guide)]
        self.assertTrue(any(statement in block for block in blocks), statement)
        for block in blocks:
            block = block.replace(statement, "")
            if re.search(r"NETOPS_CPUS|CPU (?:quota|limit|allocation)", block, re.IGNORECASE):
                self.assertNotRegex(block, r"(?i)concurren|simultaneous|at (?:once|a time)|in parallel")

    def test_dk12_rejects_conflicting_examples_and_missing_descriptions(self):
        template = (ROOT / "env.example").read_text()
        guide = (ROOT / "docs/quickstart-1.0.md").read_text()
        for original, replacement in (("`NETOPS_PORT=8443`", "`NETOPS_PORT=9443`"),
                                      ("`https://localhost:8443/mcp`", "`https://localhost:9443/mcp`"),
                                      ("(default `1g`). Set the container memory limit.", "(default `1g`).")):
            with self.subTest(original=original):
                self.assertIn(original, guide)
                with self.assertRaises(AssertionError):
                    self.check_install_environment(template, guide.replace(original, replacement, 1))

        cpu_comment = next(line for line in template.splitlines() if line.startswith("# Container CPU quota."))
        missing_memory = template.replace("# Container memory limit.", cpu_comment, 1)
        self.assertNotEqual(missing_memory, template)
        with self.assertRaisesRegex(AssertionError, "NETOPS_MEMORY template description"):
            self.check_install_environment(missing_memory, guide)

    def test_dk12_rejects_cpu_quota_claim_on_a_wrapped_line(self):
        guide = (ROOT / "docs/quickstart-1.0.md").read_text()
        original = "Set the container CPU quota."
        self.assertIn(original, guide)
        mutated = guide.replace(original, original + " Increase it to allow\n  more requests at once.", 1)
        with self.assertRaisesRegex(AssertionError, "more requests at once"):
            self.check_cpu_quota(mutated)

    def test_distribution_is_github_only(self):
        readme = (Path(__file__).resolve().parents[1] / 'README.md').read_text()
        self.assertIn('NetOps is distributed exclusively through GitHub: the source repository, GitHub Releases, and container images in GitHub Container Registry (GHCR). It is not distributed through PyPI.', readme)
        self.assertNotIn('not published to PyPI by default', readme)

    def test_install_and_upgrade_instructions_follow_product_version(self):
        root = Path(__file__).resolve().parents[1]
        version = re.search(r'__version__ = "([^"]+)"', (root / 'src/netops/__init__.py').read_text())[1]
        readme = (root / 'README.md').read_text()
        guide = (root / 'docs/quickstart-1.0.md').read_text()
        for document in (readme, guide):
            downloads = re.findall(r'netops/releases/download/v([^/]+)/', document)
            self.assertTrue(downloads)
            self.assertEqual(set(downloads), {version})
            self.assertIn(f'netops-{version}-SHA256SUMS.sigstore.json', document)
            self.assertIn(f'netops-{version}-SHA256SUMS', document)
        self.assertIn('a 1.0.20 instance', readme)
        self.assertIn('"upgrade":{"from":"1.0.20","to":"1.0.21"}', guide)
        for document in (readme, guide):
            self.assertIn('NetOps 1.0.21 accepts Admin enrollments issued by 1.0.20 when only the profile files changed by this release differ and the device configuration, administrator accounts, firmware, `notify` and the export status file stay the same.', document)
        self.assertIn('/blob/v1.0.20/docs/quickstart-1.0.md#upgrade-from-the-previous-release', guide)
        self.assertIn('Admin needs no notification channel', guide)
        self.assertIn('../release/notes-1.0.21.md#upgrade', guide)
        self.assertIn('(#prepare-the-1021-instance)', guide)
        self.assertIn('netops-1021', guide)

    def test_current_release_documents_page_boundary_security_fix(self):
        root = Path(__file__).resolve().parents[1]
        notes = (root / 'release/notes-1.0.7.md').read_text()
        security = notes.split('## Security\n', 1)[1].split('\n## ', 1)[0]
        for phrase in ('1.0.6', 'ssh_read', 'schema_read', 'session', 'transport',
                       'page boundary', 'two pages', 'before hashing and pagination', 'Upgrade to 1.0.7'):
            self.assertIn(phrase, security)
        changelog = (root / 'docs/changelog-archive.md').read_text()
        heading = re.search(r'(?m)^## 1\.0\.7 - (?:TODO\(release-date\)|\d{4}-\d{2}-\d{2})$', changelog)
        current = changelog[heading.end():].split('\n## ', 1)[0]
        self.assertIn('### Security', current)
        self.assertIn('page boundary', current)

    def test_documented_tool_counts_follow_the_source(self):
        root = Path(__file__).resolve().parents[1]

        def assigned(path, name):
            for node in ast.parse((root / path).read_text()).body:
                if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
                    value = node.value
                    return [key.value for key in value.keys] if isinstance(value, ast.Dict) else [item.value for item in value.elts]
            raise AssertionError(name)

        # The documents count the served tools: a registered Helper tool whose package has no implementation yet
        # is neither listed nor callable (netops_helper.registry). The tooling job runs without an installed product,
        # so the registry is imported from the source tree.
        for source in ('components/netops-helper/src', 'components/netops-core/src', 'src'):
            if str(root / source) not in sys.path:
                sys.path.insert(0, str(root / source))
        from netops_helper import registry
        schemas = assigned('components/netops-helper/src/netops_helper/proxy.py', 'TOOL_ARGUMENT_SCHEMAS')
        self.assertTrue(registry.NEW_TOOLS <= set(schemas))
        helper = len(schemas) - len(registry.unpublished())
        auditor = len(assigned('components/netops-auditor/src/netops_auditor/mcp_server.py', 'TOOL_NAMES'))
        tree = api_compare.Tree(root)
        admin_role, admin_path = api_compare.SERVERS[2]
        admin_source = tree.text(admin_path)
        published_admin = len(api_compare.server_tools(admin_role, admin_source, read_text=tree.text))
        without_admin = helper + auditor
        guide = (root / 'docs/quickstart-1.0.md').read_text()
        version = tree.version()
        documented = re.search(
            rf'NetOps {re.escape(version)} prints `(\d+)`, with {helper} Helper, {auditor} Auditor and (\d+) Admin tools\. '
            rf'On an instance initialized with `init --disable-admin` it prints `{without_admin}`', guide)
        self.assertIsNotNone(documented)
        total, admin = map(int, documented.groups())
        self.assertEqual(admin, published_admin)
        self.assertEqual(total, without_admin + admin)
        self.assertIn(f'the tool count of step 9 is then `{without_admin}` instead of `{total}`', guide)
        self.assertIn('Compare `version` with the version in the signed manifest', guide)
        self.assertIn(f'NetOps {version} reports '
                      f'`{{"admin":{admin},"auditor":{auditor},"helper":{helper}}}` under `tools`.', guide)
        tools = (root / 'components/netops-helper/docs/tools.md').read_text()
        self.assertIn(f'It exposes {helper} Helper tool names', tools)
        readme = (root / 'README.md').read_text()
        self.assertIn(f'**{helper} Helper, {auditor} Auditor and {admin} Admin tools**', readme)
        self.assertEqual((helper, auditor, admin), (39, 8, 19))

    def test_readme_is_a_short_presentation(self):
        readme = (ROOT / 'README.md').read_text(encoding='utf-8')
        version = re.search(r'__version__ = "([^"]+)"', (ROOT / 'src/netops/__init__.py').read_text())[1]
        self.assertLessEqual(len(readme.encode('utf-8')), 12 * 1024)
        self.assertIn(f'This README describes NetOps {version}', readme)
        self.assertIn('## Supported platforms', readme)
        self.assertIn('(docs/verified-support.md)', readme)
        self.assertNotIn('**✓**', readme)
        self.assertNotIn('| OS (profile)', readme)
        self.assertNotIn('Live verification of NetOps', readme)

    def test_normalized_coverage_matrix_and_legend_stay_consistent(self):
        verified = (ROOT / 'docs/verified-support.md').read_text(encoding='utf-8')
        block = verified.split('**✓**', 1)[1].split('Catalogue, triage', 1)[0]
        header = next(line for line in block.splitlines() if line.startswith('| OS '))
        lag_column = [cell.strip() for cell in header.split('|')[1:-1]].index('LAG')
        for line in block.splitlines():
            if not line.startswith('| ') or line.startswith('| OS '):
                continue
            cells = [cell.strip() for cell in line.split('|')[1:-1]]
            if any(profile in cells[0] for profile in ('extreme_exos', 'cisco_', 'arista_eos', 'juniper_junos')):
                self.assertIn('⁶', cells[lag_column], cells[0])
            for label in ('replay', 'transit', 'ARP'):
                if label in cells[-1]:
                    self.assertIn(f'**{label}** means', verified)
        self.assertNotIn('shared router reads', block)

    def test_canonical_value_release_links_resolve_to_the_contract(self):
        root = Path(__file__).resolve().parents[1]
        for name in ('docs/changelog-archive.md', 'release/notes-1.0.7.md'):
            text = (root / name).read_text()
            matches = re.findall(r'\[[^\]]+\]\(([^)]+#operational-value-names)\)', text)
            self.assertEqual(len(matches), 1, name)
            path, anchor = matches[0].split('#')
            target = (root / name).parent / path
            self.assertIn('## Operational value names', target.read_text())
