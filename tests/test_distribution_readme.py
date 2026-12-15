import ast
import re
import sys
import unittest
from pathlib import Path

from release import api_compare, check_source


ROOT = Path(__file__).resolve().parents[1]
OPTION_TOPICS = {
    "NETOPS_IMAGE": r"signed image digest",
    "NETOPS_BIND_IP": r"host address",
    "NETOPS_PORT": r"(?:host|HTTPS) port",
    "NETOPS_SERVER_NAME": r"DNS name",
    "NETOPS_CPUS": r"CPU quota",
    "NETOPS_MEMORY": r"memory limit",
    "NETOPS_FORTIADC_BACKUP_KEY_FILE": r"container path.*\bkey\b",
    "NETOPS_TRUSTED_SOURCES": r"trusted source",
}


def quickstart_version(product_version):
    # The transition guide is prepared before the product version bump.
    return '1.0.22' if product_version == '1.0.21' else product_version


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
        version = re.search(r'__version__ = "([^"]+)"', (ROOT / 'src/netops/__init__.py').read_text())[1]
        readme = (ROOT / 'README.md').read_text()
        guide = (ROOT / 'docs/quickstart-1.0.md').read_text()
        target = quickstart_version(version)
        for document, release in ((readme, version), (guide, target)):
            downloads = re.findall(r'netops/releases/download/v([^/]+)/', document)
            self.assertEqual(set(downloads), {release})
            self.assertIn(f'netops-{release}-SHA256SUMS.sigstore.json', document)
            self.assertIn(f'netops-{release}-SHA256SUMS', document)
        self.assertIn('docs/quickstart-1.0.md#upgrade-from-the-previous-release', readme)
        series, patch = version.rsplit('.', 1)
        previous = f'{series}.{int(patch) - 1}'
        self.assertIn(f'a {previous} instance', readme)
        self.assertIn(f'NetOps {version} refuses earlier state volumes', readme)
        self.assertIn('Admin enrollments do not carry over', readme)
        self.assertIn('This guide describes NetOps ' + target, guide)
        self.assertEqual(set(re.findall(r'refs/tags/v([0-9.]+)', guide)), {target})
        for earlier in ('1.0.21', previous):
            self.assertNotIn(f'netops-{earlier}-SHA256SUMS', guide)
            self.assertNotIn(f'netops-{earlier}-manifest.json', guide)
        upgrade = guide.split('## Upgrade from the previous release', 1)[1].split('\n## ', 1)[0]
        self.assertIn(f'NetOps {version} refuses earlier state volumes. Move a {previous} instance with '
                      '[export and import](transfer.md).', upgrade)
        self.assertIn('From 1.0.20 or earlier, configure a clean 1.0.22 instance from your original inputs. '
                      'For 1.0.21, start a restored copy with 1.0.22 using its release instructions.', upgrade)
        self.assertIn('After the first start, check the target version in the `instance_start` audit record. '
                      'Re-enroll each listed Admin device with `admin enroll` before making changes', upgrade)
        self.assertIn('admin-configuration.md#enrollment-after-the-import-into-1023', upgrade)
        # With syslog audit the delivered records leave the volume: the receiver archive is kept as well.
        for text in (readme, upgrade, (ROOT / 'docs/transfer.md').read_text(),
                     (ROOT / 'CHANGELOG.md').read_text(), (ROOT / f'release/notes-{version}.md').read_text()):
            self.assertIn('receiver archive', text)
        # The conversion of the previous release no longer exists: no converting start, no upgrade field.
        for retired in ('"upgrade":{"from"', 'converting start', 'converts the restored state', 'netops-1022'):
            self.assertNotIn(retired, upgrade)
        self.assertIn('### Rollback', upgrade)

    def test_documentation_does_not_depend_on_retired_releases(self):
        retired = r'1\.0\.(?:[0-9]|1[0-9]|2[01])(?!\d)'
        for name in ('release/support-evidence.json', 'docs/verified-support.md',
                     'docs/release-history.md', 'docs/quickstart-1.0.md'):
            text = (ROOT / name).read_text()
            with self.subTest(name=name):
                links = re.findall(r'(?:netops/(?:releases/(?:download|tag)|blob)/v|'
                                   r'ghcr\.io/[^/]+/netops:)' + retired, text)
                self.assertEqual(links, [])
        history = (ROOT / 'docs/release-history.md').read_text()
        self.assertNotIn('ghcr.io/', history)
        self.assertIn('history of the `main` branch', history.split('##', 1)[0])

    def test_no_local_references_to_retired_release_notes(self):
        archive = 'https://github.com/radek-cerny-soukr/netops/blob/v1.0.22/release/'
        retired = re.compile(rf'(?<!{re.escape(archive)})(?<![\w.-])notes-1\.0\.(?:[0-9]|1[0-9]|2[01])\.md\b')
        # These tests construct historical repositories with their own release notes.
        historical = {'release/tests/test_' + name + '.py' for name in
                      ('attempt_docs_check', 'docs_gate', 'placeholder_gate', 'source_gate')}
        broken = []
        fixtures = ('release/tests/fixtures/docs-gate/', 'release/tests/fixtures/post-release-1.0.13/')
        for name in check_source.source_files(ROOT)[0]:
            if name in historical or name.startswith(fixtures):
                continue
            if name in ('TASK.md', 'RESULT.md') or name.split('/', 1)[0] in ('ref', 'task-evidence'):
                continue
            path = ROOT / name
            if not path.is_file() or path.is_symlink():
                continue
            raw = path.read_bytes()
            if b'notes-1.0.' not in raw or b'\0' in raw:
                continue
            for number, line in enumerate(raw.decode('utf-8', errors='replace').splitlines(), 1):
                if retired.search(line):
                    broken.append(f'{name}:{number}')
        self.assertEqual(broken, [])

    def test_archived_changelog_documents_page_boundary_security_fix(self):
        changelog = (ROOT / 'docs/changelog-archive.md').read_text()
        current = changelog.split('## 1.0.7 - ', 1)[1].split('\n## ', 1)[0]
        security = current.split('### Security\n', 1)[1].split('\n### ', 1)[0]
        for phrase in ('1.0.6', 'ssh_read', 'schema_read', 'session', 'transport',
                       'page boundary', 'two pages', 'before hashing and pagination', 'Upgrade to 1.0.7'):
            self.assertIn(phrase, security)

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
        version = quickstart_version(tree.version())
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
        name = 'docs/changelog-archive.md'
        text = (root / name).read_text()
        matches = re.findall(r'\[[^\]]+\]\(([^)]+#operational-value-names)\)', text)
        self.assertEqual(len(matches), 1, name)
        path, anchor = matches[0].split('#')
        target = (root / name).parent / path
        self.assertIn('## Operational value names', target.read_text())
