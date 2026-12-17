import hashlib
import importlib.util
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest import mock
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("source_gate", ROOT / "release/check_source.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

VM_FINDING = "lab identifier (vm number)"
SYNTHETIC_HOST = "synthetic-lab-host"
SYNTHETIC_DOMAIN = "synthetic.zone"

# A private name list as the operator's non-public check passes it (--private-names), with neutral tokens.
SYNTHETIC_NAMES = {SYNTHETIC_HOST: "host name", SYNTHETIC_DOMAIN: "domain name"}

class PublicLabIdentifiers(unittest.TestCase):
    def scan_file(self, relative, text, private_names=None):
        with TemporaryDirectory() as directory:
            path = Path(directory) / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            return gate.lab_identifier_errors(relative, path.read_text(encoding="utf-8"), private_names)

    def assert_line_findings(self, value, kinds, relative="docs/example.md", private_names=None):
        findings = self.scan_file(relative, f"heading\n\nexample `{value}` in text\n", private_names)
        self.assertEqual(findings, [f"{relative}:3: lab identifier ({kind})" for kind in kinds])
        for finding in findings:
            self.assertNotIn(value.lower(), finding.lower())

    def test_general_lab_shapes_report_only_their_type_and_line(self):
        cases = (
            ("VM987", ("vm number",)), ("vm987", ("vm number",)), ("vm 987", ("vm number",)),
            ("Vm_987", ("vm number",)), ("vM-987", ("vm number",)),
            ("rpi" + "5-test", ("host name",)), ("RPI" + "4-log", ("host name",)),
            ("192.168." + "1.9", ("internal address",)), ("10.255." + "1.9", ("internal address",)),
            ("FGT" + "0AB0000001", ("serial number",)), ("fgt" + "0ab0000001", ("serial number",)),
            ("netops-2026" + "1122-99", ("task reference",)),
            ("netops-t" + "99-example", ("task reference",)), ("Task " + "983-r3", ("task reference",)),
            ("task" + "-981", ("task reference",)), ("task #" + "980", ("task reference",)),
            ("task-" + "evidence/report.json", ("evidence path",)),
            ("VM987 at 192.168." + "1.9", ("vm number", "internal address")),
        )
        for value, kinds in cases:
            with self.subTest(value=value):
                self.assert_line_findings(value, kinds)

    def test_shortened_task_and_review_references_are_task_references(self):
        for value in ("987" + "-rv", "986" + "-r2", "985" + "-r2-rv", "98" + "-rv", "Review " + "984-RV",
                      "report_" + "987-rv_notes", "test_" + "986_r3rv_inputs", "test_" + "985r2_case", "982" + "-r4rv"):
            with self.subTest(value=value):
                self.assert_line_findings(value, ("task reference",))
        for value in ("A3-r2", "1234-r2", "15.2-r2", "15.12-r2", "verification-r2", "987-rv2", "5-rv", "r2-rv",
                      "[20260619.173755_builder_junos_262_r1]"):
            with self.subTest(value=value):
                self.assertEqual(self.scan_file("docs/example.md", f"example `{value}` in text\n"), [])

    def test_private_names_match_whole_tokens_and_their_parts(self):
        for value, kinds in (
            (SYNTHETIC_HOST, ("host name",)),
            (SYNTHETIC_HOST.upper(), ("host name",)),
            (SYNTHETIC_HOST + "-wsl", ("host name",)),
            ("node." + SYNTHETIC_HOST + ".", ("host name",)),
            ("nas." + SYNTHETIC_DOMAIN, ("domain name",)),
            (SYNTHETIC_HOST + "." + SYNTHETIC_DOMAIN, ("host name", "domain name")),
        ):
            with self.subTest(value=value):
                self.assert_line_findings(value, kinds, private_names=SYNTHETIC_NAMES)
                # without the private list the product gate checks only general shapes
                self.assertEqual(self.scan_file("docs/example.md", value), [])
        for value in ("x" + SYNTHETIC_HOST, SYNTHETIC_HOST + "x", SYNTHETIC_HOST + "_extra",
                      "synthetic lab host", "synthetic.zones"):
            with self.subTest(value=value):
                self.assertEqual(self.scan_file("docs/example.md", value, SYNTHETIC_NAMES), [])

    def test_escaped_identifiers_keep_their_line_number(self):
        escaped = chr(92) + "u0056M987"
        host = SYNTHETIC_HOST.replace("h", chr(92) + "x68")
        self.assertEqual(self.scan_file("docs/example.json", '{\n  "a": "' + escaped + '",\n  "b": "' + host + '"\n}\n',
                                        SYNTHETIC_NAMES),
                         ["docs/example.json:2: " + VM_FINDING, "docs/example.json:3: lab identifier (host name)"])

    def test_embedded_capture_keeps_its_source_line(self):
        text = '{"reply": "banner\\r\\nFGT000000000001# "}\n'
        self.assertEqual(
            self.scan_file("tests/fixtures/reply.json", text),
            ["tests/fixtures/reply.json:1: lab identifier (serial number)"],
        )
        self.assertEqual(self.scan_file("tests/fixtures/reply.json", text.replace("FGT000000000001", "FGTEXAMPLE0000001")), [])

    def test_the_public_gate_holds_no_name_list_and_no_digest_of_a_name(self):
        import re
        for name in ("LAB_IDENTIFIER_FINGERPRINTS", "LAB_WORKER_REFERENCE"):
            self.assertFalse(hasattr(gate, name), name)
        source = (ROOT / "release/check_source.py").read_text(encoding="utf-8")
        # the only digests are the pins of the vendored schema files
        self.assertEqual(set(re.findall(r"\b[0-9a-f]{64}\b", source)), set(gate.VENDORED_SCHEMA_PINS.values()))
        self.assertNotIn("fingerprint", source.lower())

    def test_the_shared_privacy_rules_hold_no_digest_of_a_name(self):
        # scripts/check_release.py is the library of rules that the gate loads (legacy()); it is public as well
        import re
        source = (ROOT / "scripts/check_release.py").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"[0-9a-fA-F]{64}", source), [])
        self.assertNotIn("hashlib", source)
        self.assertNotIn("fingerprint", source.lower())
        rules = gate.legacy(ROOT)
        # every private marker is a readable pattern, not an object that compares a digest
        for marker in rules.PRIVATE_MARKERS:
            with self.subTest(marker=marker):
                self.assertIsInstance(marker, re.Pattern)

    def test_a_test_kit_alias_is_found_with_the_private_names(self):
        # the concrete name of a test kit belongs to the operator's non-public list, not to the public rules
        names = {"synthetic-kit": "lab name"}
        for value in ("IT-synthetic-kit", "IT synthetic-kit", "it-Synthetic-Kit"):
            with self.subTest(value=value):
                self.assert_line_findings(value, ("lab name",), private_names=names)
                self.assertEqual(self.scan_file("docs/example.md", value), [])

    def test_private_name_list_format(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "names.tsv"
            path.write_text("# operator list\n\nhost name\t" + SYNTHETIC_HOST.upper() + "\n" + SYNTHETIC_DOMAIN + "\n",
                            encoding="utf-8")
            self.assertEqual(gate.load_private_names(path), {SYNTHETIC_HOST: "host name", SYNTHETIC_DOMAIN: "lab name"})
            for line in ("secret name\t" + SYNTHETIC_HOST, "host name\t", "host name\tname with space"):
                with self.subTest(line=line):
                    path.write_text(line + "\n", encoding="utf-8")
                    with self.assertRaises(ValueError) as raised:
                        gate.load_private_names(path)
                    self.assertNotIn(SYNTHETIC_HOST, str(raised.exception))

    def test_general_device_alias_and_lab_host_shapes(self):
        for value, kind in (("x-junos", "device alias"), ("k-vjunos-2", "device alias"), ("q12-fortigate", "device alias"),
                            ("z-iosvl2", "device alias"), ("m-ceos-peer", "device alias"), ("y-exos", "device alias"),
                            ("fsw-123", "device alias"), ("FAP-4567", "device alias"), ("pve-lab2", "lab host"),
                            ("ESXi_LAB", "lab host"), ("proxmox_lab9", "lab host")):
            with self.subTest(value=value):
                self.assert_line_findings(value, (kind,))
        for value in ("C-NXOS", "A-EOS", "F-EOS", "FG-60F", "X440-G2", "FortiGate-80F", "FGT-60F", "gns3-lab-2026-11-08",
                      "xx-junos", "re-exos", "iol-xe-router", "ceos-peer-a", "lab-measurements", "build-123"):
            with self.subTest(value=value):
                self.assertEqual(self.scan_file("docs/example.md", f"example `{value}` in text\n"), [])

    def test_a_numbered_device_alias_is_found_in_any_case(self):
        # a device prints its host name as configured, often in upper case
        for value in ("q12-fortigate", "Q12-FORTIGATE", "Q12-FortiGate-2", "q12-FORTIGATE", "K123-VJUNOS", "m07-EXOS-1",
                      "D07-Ceos", "z99-iosvl2"):
            with self.subTest(value=value):
                self.assert_line_findings(value, ("device alias",))
        # unnumbered catalog keys and model designations stay allowed in upper case
        for value in ("C-NXOS", "A-EOS", "F-EOS", "J-JUNOS", "FG-60F", "X440-G2", "X435-8P-4S", "FGT-60F", "N9K-C9300v",
                      "C9300-48P", "Q1-FORTIGATE", "Q1234-FORTIGATE", "AB12-FORTIGATE"):
            with self.subTest(value=value):
                self.assertEqual(self.scan_file("docs/example.md", f"example `{value}` in text\n"), [])

    def test_public_markdown_and_docs_json_are_in_scope(self):
        for relative in ("README.md", "CHANGELOG.md", "release/notes-1.0.9.md", "docs/example.md",
                         "docs/tests/guide.md", "docs/tests/example.json", "docs/fixtures/nested/example.json",
                         "fixtures/example.md", "components/netops-core/docs/guide.md",
                         "components/x/docs/a.json", "components/x/docs/tests/nested/a.json",
                         "docs/example.json", "docs/nested/example.json"):
            with self.subTest(relative=relative):
                self.assertEqual(self.scan_file(relative, '{\n  "device": "VM987"\n}\n'),
                                 [f"{relative}:2: {VM_FINDING}"])

    def test_product_names_models_and_documentation_addresses_are_allowed(self):
        text = ("FG-60F, FortiGate-80F, FortiADC-KVM 7.6.7, X440-G2, 192.0.2.10, 2001:db8::1, VMware\n"
                "XVM987, VM9870, IOSv, IOL-L2 XE 17.18.2, netops-api-ro\n"
                "RPi5 (Raspberry Pi OS 64-bit), Raspberry Pi 5, RPi4, a task list, task 1, the tasks\n")
        self.assertEqual(self.scan_file("docs/example.md", text), [])

    def test_model_abbreviation_passes_the_privacy_check(self):
        rules = gate.legacy(ROOT)
        for text in ("RPi5 (Raspberry Pi OS 64-bit)", "Raspberry Pi 5 with 8 GB RAM"):
            with self.subTest(text=text):
                self.assertEqual(gate.privacy_text(rules, "README.md", text), [])

    def test_tests_fixtures_and_code_are_in_scope(self):
        for relative in ("tests/README.md", "tests/unit/fixtures/example.md", "release/tests/example.md",
                         "release/tests/fixtures/example.md", "components/netops-core/tests/example.md",
                         "components/netops-core/tests/fixtures/example.md", "docs/example.py",
                         "release/example.json", "components/x/example.json"):
            with self.subTest(relative=relative):
                self.assertEqual(self.scan_file(relative, '"VM987"\n'), [f"{relative}:1: {VM_FINDING}"])

    def test_group_annotations_and_fixture_paths_are_scanned(self):
        self.assertEqual(
            self.scan_file("src/example.py", 'g999 = "G998"  # G997\n'),
            ["src/example.py:1: lab identifier (group reference)"],
        )
        self.assertEqual(self.scan_file("src/example.py", "g999 = 0\n"), [])
        self.assertEqual(
            self.scan_file("tests/fixtures/router_g999/reply.raw", "neutral\n"),
            ["tests/fixtures/router_g999/reply.raw:0: lab identifier (group reference)"],
        )

    def test_ip_prefixes_inside_addresses_are_allowed(self):
        for address in ("7." + "10.255.1", "7." + "192.168.1", "110.255." + "1.2", "1192.168." + "1.2"):
            with self.subTest(address=address):
                self.assertEqual(self.scan_file("docs/example.md", address), [])

class Privacy(unittest.TestCase):
    def setUp(self):
        self.rules = gate.legacy(ROOT)
    def test_os_brand_and_official_client_documentation_are_public(self):
        self.assertEqual(gate.privacy_text(self.rules, "README.md", "Raspberry Pi OS 64; https://learn.chatgpt.com/docs/extend/mcp; ghcr.io"), [])
    def test_only_the_discord_webhook_hosts_are_public(self):
        for domain, accepted in (("discord.com", True), ("discordapp.com", True), ("notdiscord.com", False),
                                 ("discord-app.com", False), ("discord.com.lab.lan", False), ("discordapp.net", False)):
            with self.subTest(domain=domain):
                text = "Use an HTTPS webhook on `" + domain + "` with path `/api/webhooks/ID/TOKEN`.\n"
                self.assertEqual(not gate.privacy_text(self.rules, "docs/helper-configuration.md", text), accepted)
    def test_only_the_github_actions_token_issuer_is_public(self):
        for domain, accepted in (("token.actions.githubusercontent.com", True), ("raw.githubusercontent.com", False),
                                 ("githubusercontent.com", False), ("token.actions.githubusercontent.com.lab.lan", False),
                                 ("actions.githubusercontent.com", False)):
            with self.subTest(domain=domain):
                text = "--certificate-oidc-issuer https://" + domain + " netops-1.0.22-SHA256SUMS\n"
                self.assertEqual(not gate.privacy_text(self.rules, "docs/quickstart-1.0.md", text), accepted)
                self.assertEqual(not gate.privacy_text(self.rules, ".github/workflows/release.yml", text), accepted)
    def test_device_identifiers_and_credential_shapes_are_rejected(self):
        material = "-----BEGIN PRIVATE" + " KEY-----" + chr(10) + "MIIA" + "A" * 120 + chr(10) + "-----END PRIVATE" + " KEY-----"
        for text in ("rpi5" + "-master", "Host 10." + "29.41.55", material):
            with self.subTest(text=text):
                self.assertTrue(gate.privacy_text(self.rules, "README.md", text))
    def test_json_escapes_cannot_hide_private_values_or_keys(self):
        import json
        values = ("/"+"home"+"/fixture-owner/private", "rpi"+"5-master", "gh"+"p_"+"A"*36)
        for value in values:
            for is_key in (False, True):
                with self.subTest(value=value, is_key=is_key):
                    document = {value: "neutral"} if is_key else {"detail": value}
                    raw = json.dumps(document)
                    raw = raw.replace("home", "h"+chr(92)+"u006fme")
                    raw = raw.replace("rpi5", "rp"+chr(92)+"u00695")
                    raw = raw.replace("ghp_", "gh"+chr(92)+"u0070_")
                    self.assertTrue(gate.privacy_text(self.rules, "docs/report.json", raw))

    def test_non_json_and_malformed_json_escapes_are_scanned(self):
        for suffix in (".py", ".ps1", ".yaml", ".example", ".md", ".json"):
            for code in ("x70", "u0070", "U00000070"):
                raw = "VALUE=gh" + chr(92) + code + "_" + "A"*36
                with self.subTest(suffix=suffix, code=code):
                    self.assertTrue(gate.privacy_text(self.rules, "fixture"+suffix, raw))

    def test_archived_paths_have_no_escape_exemption(self):
        raw = "VALUE=gh" + chr(92) + "u0070_" + "A"*36
        for relative in ("docs/archive/0.x/standalone-layout/components/netops-helper/tests/test_supply_chain.py",
                         "docs/archive/0.x/fixture.py", "docs/archive/0.x/fixture.json"):
            with self.subTest(relative=relative):
                self.assertTrue(gate.privacy_text(self.rules, relative, raw))

    def test_excessive_escape_nesting_fails_closed(self):
        value = chr(92) + "u0070"
        for _ in range(12):
            value = value.replace(chr(92), chr(92) + "u005c")
        self.assertTrue(gate.privacy_text(self.rules, "docs/deep.txt", "gh"+value+"_"+"A"*36))

    def test_documentation_addresses_are_accepted(self):
        self.assertEqual(gate.privacy_text(self.rules, "README.md", "192.0.2.10; 2001:db8::1; example.invalid"), [])
        for sample in ("198.51.100.7", "203.0.113.9", "127.0.0.11", "255.255.255.0",
                       "fe80::1", "runner.example", "github.com", "Build 1.2.3.4.5 and 33.7.1.6."):
            with self.subTest(sample=sample):
                self.assertEqual(gate.privacy_text(self.rules, "README.md", sample), [])

    def test_public_image_registry_and_vendor_documentation_are_accepted(self):
        for relative, text in (
            (".github/workflows/candidate.yml", "image: docker.io/anchore/syft@sha256:" + "a" * 64),
            ("docs/compatibility-boundaries.md", "https://download.zyxel.com/GS1900-48/guide.pdf"),
            ("docs/admin-configuration.md",
             "https://docs.ruckusnetworks.com/prod/ruckus-docs/unleashed-200.15-commandref/$/restoreGUID-x"),
        ):
            with self.subTest(relative=relative):
                self.assertEqual(gate.privacy_text(self.rules, relative, text), [])

    def test_ruckus_support_domain_is_listed_once_and_accepted(self):
        domain = "support.ruckuswireless.com"
        self.assertEqual(self.rules.ALLOWED_DOMAINS.count(domain), 1)
        self.assertEqual(gate.privacy_text(self.rules, "docs/example.md", f"https://{domain}/"), [])

    def test_fortinet_lldp_exception_matches_only_the_field_key(self):
        relative = "components/netops-helper/tests/fixtures/real/fortinet/fortios_7.6.8_operational/lldp.txt"
        field = "lldp.neighbor.0.created.local"
        field_line = field + ": <anonymized>"
        self.assertEqual(gate.privacy_text(self.rules, relative, field_line), [])

        for path, text in (
            ("docs/example.txt", field_line),
            (relative, "# " + field_line),
            (relative, field + ":<anonymized>"),
            (relative, "router.local: <anonymized>"),
            (relative, "lab.0.firma.cz: <anonymized>"),
            (relative, field + ": router.local"),
            ("docs/example.md", "router.local: <anonymized>"),
            ("docs/example.txt", "https://lab.firma.cz/"),
        ):
            with self.subTest(path=path, text=text):
                self.assertEqual(gate.privacy_text(self.rules, path, text), ["network or domain material in " + path])

    def test_fortinet_lldp_exception_covers_json_captures_of_the_same_field_keys(self):
        relative = "components/netops-helper/tests/fixtures/real/fortinet/fortios_8.0.2_operational/captures.json"
        fields = ("lldp.neighbor.0.created.local", "lldp.neighbor.1.expire.local", "lldp.neighbor.0.updated.local",
                  "lldp.neighbor.0.updated.last.local")
        output = "".join(field + ": 2026-12-01 23:19:12 +0100\n" for field in fields)
        capture = json.dumps({"lldp_details": {"command": "diagnose lldp rx neighbor details", "output": output}},
                             indent=2)
        self.assertEqual(gate.privacy_text(self.rules, relative, capture), [])

        for path, value in (
            ("components/netops-helper/tests/fixtures/real/fortinet/fortios_8.0.2_operational/other.json", output),
            (relative, "x " + output),
            (relative, fields[0] + ": router.local\n"),
            (relative, "lldp.neighbor.0.system.name.local: a\n"),
            (relative, "lab.0.firma.cz: a\n"),
        ):
            with self.subTest(path=path, value=value):
                text = json.dumps({"lldp_details": {"output": value}}, indent=2)
                self.assertEqual(gate.privacy_text(self.rules, path, text), ["network or domain material in " + path])

    def test_protocol_constants_and_derived_solicited_node_groups_are_accepted(self):
        # constants of the Admin fixtures and tests that are not site material
        for sample in ("ff:ff:ff:ff:ff:ff", "FF:FF:FF:FF:FF:FF", "01:00:5e:90:10:01", "01:00:5E:90:10:FF",
                       "firmware 200.15.6.212 build 27", "ExtremeXOS 31.7.1.4-patch1-56", "permit ip 203.0.113.176 0.0.0.254 any",
                       "FF02::1:FF00:1", "ff02::1:ff00:12", "ff02::1:ff00:0", "FF02::1:FF00:5300"):
            with self.subTest(sample=sample):
                self.assertEqual(gate.privacy_text(self.rules, "fixtures/sample.txt", sample), [])

    def test_other_multicast_versions_masks_and_solicited_node_tails_stay_refused(self):
        # a solicited-node group keeps the low 24 bits of the unicast address: groups whose 24-bit suffix has a
        # non-zero high byte (ff55, fffc, FF12) stay refused, as does the ff05 group outside the solicited-node range
        for sample in ("ff02::1:" + "ff55:0", "ff02::1:" + "fffc:0", "FF02::1:" + "FF12:3456", "ff05::1:" + "ff00:1",
                       "224.0." + "0.9", "01:00:5e:" + "00:00:09", "01:00:5e:" + "90:11:01", "200.15." + "6.213", "31.7." + "1.5",
                       "0.0." + "0.253", "fe:ff:ff:" + "ff:ff:ff"):
            with self.subTest(sample=sample):
                self.assertIn("network or domain material in fixtures/sample.txt",
                              gate.privacy_text(self.rules, "fixtures/sample.txt", sample))

    def test_source_domains_and_sentence_ending_addresses_are_refused(self):
        relative = "docs/source-gate-fixture.md"
        for payload, marker in (
            ("mail to mail." + "operator-domain.cz\n", "holds a domain outside"),
            ("The management address is 10.0" + ".0.1.\n", "holds an address"),
            ("The peer is fd12:3456" + ":789a::1.\n", "holds an IPv6 address"),
            ("The mirror is operator-domain" + ".cz.\n", "holds a domain outside"),
        ):
            with self.subTest(payload=payload):
                text = "# note\n\n" + payload
                errors = self.rules._address_errors(relative, text, True)
                self.assertTrue(any(marker in error for error in errors), errors)
                self.assertIn("network or domain material in " + relative,
                              gate.privacy_text(self.rules, relative, text))

    def test_every_private_key_pem_header_requires_material_rejection(self):
        relative = "fixture.py"
        payload = "MII" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef" * 2
        for header in ("OPENSSH PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY",
                       "ENCRYPTED PRIVATE KEY", "PRIVATE KEY"):
            with self.subTest(header=header):
                text = "VALUE = 1\n# -----BEGIN {0}-----\n# {1}\n# -----END {0}-----\n".format(header, payload)
                self.assertIn("private key material in " + relative,
                              gate.privacy_text(self.rules, relative, text))
        self.assertEqual(gate.privacy_text(
            self.rules, relative,
            "VALUE = 1\n# -----BEGIN PRIVATE KEY----- (marker only, no material)\n"), [])

    def test_diagnostic_multicast_exception_requires_its_negative_fixture(self):
        import ipaddress
        relative = "components/netops-helper/tests/test_fortios_diagnostics.py"
        source = (ROOT / relative).read_text(encoding="utf-8")
        self.assertEqual(self.rules._address_errors(relative, source, False), [])
        self.assertTrue(self.rules._address_errors("tests/other.py", source, False))
        for before, after in (
            ("def test_invalid_request(kwargs):", "def test_accepted_request(kwargs):"),
            ("values.update(kwargs)", "pass"),
            ("values.update(kwargs)", "values.update(kwargs)\n    values.clear()"),
            ("pytest.raises(ValueError)", "pytest.raises(AssertionError)"),
            ("d.validate(**values)", "d.authorize(**values)"),
        ):
            with self.subTest(before=before, after=after):
                self.assertIn(before, source)
                self.assertTrue(self.rules._address_errors(
                    relative, source.replace(before, after, 1), False))
        address = str(ipaddress.IPv4Address(0xE0000001))
        self.assertTrue(self.rules._address_errors(
            relative, source + "\nOTHER = " + repr(address) + "\n", False))
        private_source = source.replace(address, str(ipaddress.ip_address(0xC0A80A14)))
        self.assertTrue(self.rules._address_errors(relative, private_source, False))

    def test_real_exos_exceptions_are_bound_to_their_files_and_layouts(self):
        import ipaddress
        version = str(ipaddress.ip_address(0x03000002))
        row = "acl              " + version + "     0    Ready        Mon Oct 19 14:47:28 2026  Vital\n"
        processes = "components/netops-helper/tests/fixtures/real/exos/x435-8p-4s_33.7.1.6/processes.txt"
        self.assertEqual(self.rules._address_errors(processes, row, True), [])
        for relative, text in ((processes.replace("processes", "arp_table"), row),
                               ("components/netops-helper/tests/fixtures/docs/processes.txt", row),
                               (processes, "gateway " + version + "\n")):
            with self.subTest(relative=relative, text=text):
                self.assertTrue(self.rules._address_errors(relative, text, True))
        event = "11/08/2026 22:15:28.34 <Info:HAL.Card.Info> Switch is operational\n"
        log = "components/netops-helper/tests/fixtures/real/exos/exosvm_33.6.1.14/log_messages.txt"
        self.assertEqual(self.rules._address_errors(log, event, True), [])
        self.assertTrue(self.rules._address_errors("docs/example.md", event, True))
        self.assertTrue(self.rules._address_errors(log, "server HAL.Card.Info\n", True))

    def test_bridge_identifiers_pass_only_with_a_documentation_mac(self):
        documented = "BridgeID : 80:00:00:00:5e:00:53:0a\n"
        self.assertEqual(self.rules._address_errors("fixture.txt", documented, True), [])
        private = "BridgeID : 80:00:" + ":".join("%02x" % part for part in (0x3C, 0x2A, 0xF4, 0x11, 0x22, 0x33)) + "\n"
        self.assertTrue(self.rules._address_errors("fixture.txt", private, True))

    def test_only_the_listed_well_known_multicast_groups_are_accepted(self):
        import ipaddress
        for value, accepted in ((0xE0000005, True), (0xE0000006, True), (0xE0000012, True), (0xE0000001, False),
                                (0xE0000007, False), (0xEF010203, False)):
            text = "group " + str(ipaddress.ip_address(value)) + "\n"
            with self.subTest(value=value):
                self.assertEqual(not self.rules._address_errors("fixture.txt", text, True), accepted)

    def test_only_the_broadcast_mac_constant_is_accepted(self):
        for octets, accepted in (((0xFF,) * 6, True), ((0xFF,) * 5 + (0xFE,), False), ((0x7F,) + (0xFF,) * 5, False),
                                 ((0x01, 0x00, 0x5E, 0x00, 0x00, 0x05), False), ((0x33, 0x33, 0, 0, 0, 1), False)):
            value = ":".join("%02x" % octet for octet in octets)
            text = "mac " + value + "\n"
            with self.subTest(value=value):
                self.assertEqual(not self.rules._address_errors("fixture.txt", text, True), accepted)
                self.assertEqual(not gate.privacy_text(self.rules, "fixture.json", '{"mac": "' + value + '"}'), accepted)
                self.assertEqual(not self.rules._address_errors("fixture.txt", text.upper(), True), accepted)

    def test_network_mac_path_and_credential_material_are_refused(self):
        import ipaddress
        values = (
            str(ipaddress.ip_address(0x08080808)),
            str(ipaddress.ip_address(0xC0A80102)),
            str(ipaddress.ip_address(0x64400307)),
            str(ipaddress.ip_address((0xFD12 << 112) + (0x3456 << 96) + 1)),
            str(ipaddress.ip_address((0xFE80 << 112) + (0x1234 << 16) + 0xABCD)),
            ":".join("%02x" % part for part in (0x3C,0x2A,0xF4,0x11,0x22,0x33)),
            "/" + "home" + "/fixture-owner/private",
            "gh" + "p_" + "A" * 36,
        )
        for value in values:
            with self.subTest(value=value):
                self.assertTrue(gate.privacy_text(self.rules, "docs/example.md", value))

    def test_private_evidence_paths_are_refused(self):
        for value in ("work/" + "claude-105-x/result.json", "see work/" + "codex-105-x/notes.md"):
            with self.subTest(value=value):
                self.assertTrue(gate.privacy_text(self.rules, "docs/example.md", value))
        self.assertTrue(gate.privacy_text(self.rules, "work/" + "claude-105-x/result.json", "neutral"))
        for value in ("network/claude-client", "the work/ directory", "framework/codex-cli"):
            with self.subTest(value=value):
                self.assertEqual(gate.privacy_text(self.rules, "docs/example.md", value), [])

    def test_repeated_privacy_scan_has_a_bounded_runtime(self):
        import subprocess, sys
        script = (
            "import importlib.util,pathlib,sys;"
            "p=pathlib.Path(sys.argv[1]);"
            "s=importlib.util.spec_from_file_location('public_source',p/'release/check_source.py');"
            "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);r=m.legacy(p);"
            "text='generic Linux ARM64 builder documentation; '+chr(10);"
            "assert all(m.privacy_text(r,'docs/performance.md',text*25000)==[] for _ in range(3))"
        )
        result = subprocess.run([sys.executable,"-B","-c",script,str(ROOT)],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

SCHEMA_DIR = "release/schema/cyclonedx-1.7/"
SCHEMA_FILES = ("PROVENANCE.json", "bom-1.7.schema.json", "cryptography-defs.schema.json",
                "jsf-0.82.schema.json", "spdx.schema.json")

class VendoredSchemas(unittest.TestCase):
    def setUp(self):
        self.rules = gate.legacy(ROOT)

    def scan(self, relative, text):
        return gate.privacy_text(self.rules, relative, text)

    def source(self, name):
        return (ROOT / SCHEMA_DIR / name).read_bytes().decode("utf-8")

    def test_pinned_vendored_schemas_pass_only_their_domain_scan(self):
        for name in SCHEMA_FILES:
            with self.subTest(name=name):
                text = self.source(name)
                self.assertTrue(self.rules._address_errors(SCHEMA_DIR + name, text, True))
                self.assertEqual(self.scan(SCHEMA_DIR + name, text), [])

    def test_any_changed_byte_restores_the_domain_scan(self):
        for name in SCHEMA_FILES:
            text = self.source(name)
            index = text.index('"', len(text) // 2)
            for changed in (text + chr(10), text[:-1], text[:index] + "'" + text[index + 1:]):
                with self.subTest(name=name, size=len(changed)):
                    self.assertIn("network or domain material in " + SCHEMA_DIR + name,
                                  self.scan(SCHEMA_DIR + name, changed))

    def test_other_privacy_checks_still_apply_to_vendored_paths(self):
        import hashlib, ipaddress
        from unittest import mock
        relative = SCHEMA_DIR + "spdx.schema.json"
        text = self.source("spdx.schema.json")
        for payload, reason in (
            ('"rpi' + '5-master"', "private marker in "),
            ('"gh' + 'p_' + "A" * 36 + '"', "credential-shaped material in "),
            ('"' + str(ipaddress.ip_address(0xC0A80A14)) + '"', "network or domain material in "),
            ('"' + str(ipaddress.ip_address((0xFD12 << 112) + (0x3456 << 96) + 1)) + '"', "network or domain material in "),
            ('"' + ":".join("%02x" % part for part in (0x3C, 0x2A, 0xF4, 0x11, 0x22, 0x33)) + '"',
             "network or domain material in "),
        ):
            changed = text.replace('"enum": [', '"enum": [' + payload + ", ", 1)
            self.assertNotEqual(changed, text)
            with self.subTest(payload=payload):
                self.assertIn(reason + relative, self.scan(relative, changed))
                repinned = {relative: hashlib.sha256(changed.encode("utf-8")).hexdigest()}
                with mock.patch.dict(gate.VENDORED_SCHEMA_PINS, repinned):
                    self.assertIn(reason + relative, self.scan(relative, changed))
        domain_only = text.replace('"enum": [', '"enum": ["operator-domain' + '.cz", ', 1)
        repinned = {relative: hashlib.sha256(domain_only.encode("utf-8")).hexdigest()}
        with mock.patch.dict(gate.VENDORED_SCHEMA_PINS, repinned):
            self.assertEqual(self.scan(relative, domain_only), [])

    def test_identical_content_outside_the_pinned_paths_is_scanned(self):
        text = self.source("bom-1.7.schema.json")
        for relative in ("docs/bom-1.7.schema.json", SCHEMA_DIR + "copy/bom-1.7.schema.json",
                         SCHEMA_DIR + "extra.schema.json", "release/schema/bom-1.7.schema.json"):
            with self.subTest(relative=relative):
                self.assertIn("network or domain material in " + relative, self.scan(relative, text))
        self.assertIn("network or domain material in docs/source.json",
                      self.scan("docs/source.json", '{"source": "https://operator-domain' + '.cz/x"}'))

    def test_pins_match_provenance_and_the_sbom_gate(self):
        import ast, hashlib, json
        provenance = json.loads(self.source("PROVENANCE.json"))
        recorded = {SCHEMA_DIR + item["file"]: item["sha256"]
                    for item in provenance["files"] if item["file"].endswith(".json")}
        tree = ast.parse((ROOT / "release/sbom_gate.py").read_text())
        pins = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "PINS" for t in node.targets))
        self.assertEqual(recorded, {SCHEMA_DIR + name: sha for name, sha in pins.items()})
        provenance_path = SCHEMA_DIR + "PROVENANCE.json"
        expected = dict(recorded)
        expected[provenance_path] = hashlib.sha256((ROOT / provenance_path).read_bytes()).hexdigest()
        self.assertEqual(gate.VENDORED_SCHEMA_PINS, expected)
        for relative, sha in expected.items():
            self.assertEqual(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(), sha)

class BuildInputs(unittest.TestCase):

    def test_only_the_test_stage_checks_the_installation_against_the_build_context(self):
        dockerfile = (ROOT / "Dockerfile").read_text()
        stage = dockerfile.split("FROM runtime AS test\n")[1].split("FROM runtime AS production")[0]
        command = "python -B /repo/release/check_installed.py"
        self.assertIn("RUN --network=none --mount=type=bind,target=/repo " + command, stage)
        self.assertEqual(dockerfile.count(command), 1)
        context = (ROOT / ".dockerignore").read_text().splitlines()
        for script in ("check_installed", "engine_regression", "unit_shards"):
            self.assertIn(f"!release/{script}.py", context)

    def test_runtime_bootstrap_source_is_in_the_narrow_build_context(self):
        source = ROOT / "release/start.c"
        self.assertTrue(source.is_file())
        self.assertFalse(source.is_symlink())
        self.assertIn("COPY release/start.c /build/start.c",
                      (ROOT / "Dockerfile").read_text().splitlines())
        self.assertIn("!release/" + chr(10) + "release/**" + chr(10) +
                      "!release/start.c" + chr(10),
                      (ROOT / ".dockerignore").read_text())

    def test_base_image_and_all_build_inputs_are_pinned_with_hashes(self):
        import re
        first = (ROOT / "Dockerfile").read_text().splitlines()[0]
        self.assertRegex(first, r"^FROM python:[^@\s]+@sha256:[0-9a-f]{64} AS base$")
        for name in ("requirements.lock", "build-requirements.lock"):
            with self.subTest(name=name):
                text = (ROOT / name).read_text()
                active = chr(10).join(line for line in text.splitlines()
                                     if not line.lstrip().startswith("#"))
                self.assertIn("--hash=sha256:", active)
                for forbidden in ("--trusted-host", "http://", "file:", "--no-index"):
                    self.assertNotIn(forbidden, active)

    def test_optional_build_ca_reaches_only_the_downloading_steps_as_a_secret(self):
        for name, steps in (("Dockerfile", 4), ("release/engine-regression.Dockerfile", 1)):
            with self.subTest(dockerfile=name):
                self.check_optional_build_ca((ROOT / name).read_text(), steps)

    def check_optional_build_ca(self, text, steps):
        import re

        lines = text.splitlines()
        mount = "RUN --mount=type=secret,id=extra_ca,required=false --mount=type=tmpfs,target=/run/netops-ca \\"
        bundle = ("    if [ -s /run/secrets/extra_ca ]; then cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca"
                  " > /run/netops-ca/ca.pem && export PIP_CERT=/run/netops-ca/ca.pem"
                  " SSL_CERT_FILE=/run/netops-ca/ca.pem; fi \\")
        runs = re.findall(r"^RUN [^\n]*(?:(?<=\\)\n[^\n]*)*", text, re.MULTILINE)
        downloads = [run for run in runs
                     if re.search(r"\bapk (?:add|upgrade|fetch)\b", run)
                     or ("pip install" in run and "--no-index" not in run)]
        self.assertEqual(len(downloads), steps)
        for run in downloads:
            run_lines = run.splitlines()
            with self.subTest(run=run_lines[0]):
                self.assertEqual(run_lines[:2], [mount, bundle])
                self.assertTrue(run_lines[2].startswith("    && "))
        self.assertEqual(text.count("extra_ca"), 3 * len(downloads))
        self.assertEqual(text.count("/run/netops-ca/ca.pem"), 3 * len(downloads))
        for line in lines:
            if line.split(" ", 1)[0] in ("COPY", "ADD", "ENV", "ARG"):
                self.assertNotIn("extra_ca", line)
                self.assertNotIn("netops-ca", line)

    def test_wheel_is_built_with_the_commit_time_as_source_date_epoch(self):
        import re
        lines = (ROOT / "Dockerfile").read_text().splitlines()
        builder = lines.index("FROM base AS builder")
        runtime = lines.index("FROM base AS runtime")
        stage = lines[builder:runtime]
        self.assertEqual(stage[1], "ARG SOURCE_DATE_EPOCH")
        wheel = next(index for index, line in enumerate(stage) if "pip wheel" in line)
        guard = max(index for index, line in enumerate(stage[:wheel + 1]) if line.startswith("RUN "))
        self.assertTrue(stage[guard].startswith('RUN case "$SOURCE_DATE_EPOCH" in ""|*[!0-9]*) '))
        self.assertIn("exit 1;; esac", stage[guard])
        commit_time = '--build-arg SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"'
        # candidate.yml builds the product once (its arm64 unit shards pull the pushed digest);
        # ci.yml builds it once in each unit shard (parallel jobs on separate runners)
        for workflow, build, jobs in (("candidate.yml", "docker buildx build ", ("build",)),
                                      ("ci.yml", "docker build ", ("unit",))):
            with self.subTest(workflow=workflow):
                text = (ROOT / ".github/workflows" / workflow).read_text().replace("\\\n", " ")
                sections = re.split(r"(?m)^  ([a-z][a-z0-9_-]*):\n", text.split("\njobs:\n", 1)[1])[1:]
                builders = {}
                for job, body in zip(sections[::2], sections[1::2]):
                    # The test target reuses the built runtime and does not build a wheel.
                    calls = [line for line in body.splitlines() if build in line and " -f " not in line
                             and ' --target test --build-context "runtime=docker-image://' not in line]
                    if calls:
                        builders[job] = calls
                self.assertEqual(sorted(builders), sorted(jobs))
                for job, calls in builders.items():
                    with self.subTest(job=job):
                        self.assertEqual(len(calls), 1)
                        self.assertIn(commit_time, calls[0])

class SharedProductBoundaries(unittest.TestCase):
    def setUp(self):
        import tempfile, shutil, subprocess, tomllib
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        files = ["pyproject.toml", "src/netops/__init__.py", "scripts/check_release.py", "README.md",
                 ".github/workflows/ci.yml", ".github/workflows/candidate.yml", ".github/workflows/codeql.yml"]
        for role in ("core","helper","auditor","admin"):
            files += ["components/netops-"+role+"/pyproject.toml",
                      "components/netops-"+role+"/src/netops_"+role+"/__init__.py"]
        for name in files:
            target=self.root/name
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(ROOT/name,target)
        version = tomllib.loads((self.root / "pyproject.toml").read_text())["project"]["version"]
        for name in ("candidate.yml", "codeql.yml"):
            workflow = self.root / ".github/workflows" / name
            text = workflow.read_text(encoding="utf-8")
            workflow.write_text(gate.CANDIDATE_BRANCH.sub(f"release/{version}-candidate", text), encoding="utf-8")
        subprocess.run(["git","init","-q",str(self.root)],check=True,capture_output=True)
        (self.root / ".git/info/exclude").write_text("__pycache__/\n", encoding="utf-8")
        subprocess.run(["git","-C",str(self.root),"add","."],check=True,capture_output=True)
        self.assertEqual(gate.check(self.root),[])

    def test_tracked_public_docs_block_the_source_gate(self):
        import subprocess

        relative = "release/notes-1.0.9.md"
        path = self.root / relative
        path.parent.mkdir()
        path.write_text("# Release note\nVerified VM987.\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", relative], check=True, capture_output=True)
        self.assertEqual(gate.check(self.root), [f"{relative}:2: {VM_FINDING}"])

    def test_tracked_extensionless_and_binary_fixtures_block_until_anonymized(self):
        import subprocess

        for relative in ("tests/fixtures/response", "tests/fixtures/response.raw"):
            with self.subTest(relative=relative):
                path = self.root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                payload = b"VM987\n"
                path.write_bytes(b"\xff" + payload if path.suffix else payload)
                self.assertEqual(gate.check(self.root), [])
                subprocess.run(["git", "-C", str(self.root), "add", relative], check=True, capture_output=True)
                self.assertEqual(gate.check(self.root), [f"{relative}:1: {VM_FINDING}"])
                path.write_bytes(b"\xffneutral\n" if path.suffix else b"neutral\n")
                self.assertEqual(gate.check(self.root), [])

    def test_only_known_task_artifacts_are_excluded_from_the_lab_identifier_check(self):
        import subprocess

        public = ("docs/TASK.md", "docs/RESULT.md", "docs/ref/review.md", "ref/review.md", "ref/nested/result.md")
        for relative in ("TASK.md", "RESULT.md", "ref/src/release-check.sh", *public):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("Verified vm987.\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True, capture_output=True)
        self.assertEqual(gate.check(self.root), [f"{relative}:1: {VM_FINDING}" for relative in sorted(public)])

    def copy_release_texts(self):
        """The untracked texts that a release run reads besides the tracked files of the temporary tree."""
        import shutil
        for name in ("docs/verified-support.md", "release/support-evidence.json"):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, self.root / name)

    def test_every_exemption_is_readable_with_its_purpose_and_branch(self):
        for relative, (purpose, branch) in gate.LAB_SCAN_EXEMPT.items():
            with self.subTest(relative=relative):
                self.assertTrue((ROOT / relative).is_file() or branch == gate.TASK_BRANCH_ONLY)
                self.assertTrue(purpose)
                self.assertIn(branch, {gate.TASK_BRANCH_ONLY, "every branch"})
        # nothing below ref/ is exempt apart from the named evidence check
        self.assertEqual([name for name in gate.LAB_SCAN_EXEMPT if name.startswith("ref/")], ["ref/src/release-check.sh"])

    def test_a_release_run_scans_the_task_branch_records(self):
        import subprocess

        for relative in ("TASK.md", "RESULT.md", "ref/src/release-check.sh"):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("Verified vm987.\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True, capture_output=True)
        self.assertEqual(gate.check(self.root), [])
        self.copy_release_texts()
        findings = [error for error in gate.check(self.root, release=True) if VM_FINDING in error]
        self.assertEqual(findings, [f"{relative}:1: {VM_FINDING}" for relative in ("RESULT.md", "TASK.md", "ref/src/release-check.sh")])

    def test_a_path_cannot_turn_a_blocking_finding_into_a_report(self):
        # The class of a finding is given where it is made; the words of the reporting classes in a path do not count.
        import subprocess

        cases = (
            ("docs/release-state text (draft).md", "Copied from /home/" + "operator/notes.\n",
             "private marker in docs/release-state text (draft).md"),
            ("docs/a: task marker (b).md", "Verified VM987.\n", "docs/a: task marker (b).md:1: " + VM_FINDING),
            ("docs/x: release-state text (y).md", "Verified VM987.\n", "docs/x: release-state text (y).md:1: " + VM_FINDING),
        )
        self.copy_release_texts()
        for relative, text, finding in cases:
            with self.subTest(relative=relative):
                path = self.root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
                subprocess.run(["git", "-C", str(self.root), "add", relative], check=True, capture_output=True)
                for run in ({}, {"release": True, "until_freeze": True}):
                    reports = []
                    self.assertIn(finding, gate.check(self.root, reports=reports, **run))
                    self.assertNotIn(finding, reports)
                    self.assertFalse(gate.reported_finding(finding))
                path.unlink()
                subprocess.run(["git", "-C", str(self.root), "rm", "-q", "--cached", relative], check=True, capture_output=True)

    def test_task_markers_are_reported_and_block_only_a_release_run(self):
        import subprocess

        relative = "src/netops/example.py"
        (self.root / relative).write_text('"""1.0.9 Z7-R: a docstring."""\ng99 = 1\n', encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", relative], check=True, capture_output=True)
        expected = [f"{relative}:1: task marker (work package)", f"{relative}:2: task marker (group identifier)"]
        self.copy_release_texts()
        reports = []
        self.assertEqual(gate.check(self.root, reports=reports), [])
        self.assertEqual(reports, expected)
        reports = []
        blocking = gate.check(self.root, release=True, until_freeze=True, reports=reports)
        self.assertFalse([error for error in blocking if "task marker" in error])
        self.assertEqual(reports[:2], expected)
        self.assertEqual([error for error in gate.check(self.root, release=True) if "task marker" in error], expected)

    def test_an_export_without_git_is_scanned_file_by_file(self):
        import shutil, subprocess, tempfile

        export = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, export, True)
        tracked = subprocess.run(["git", "-C", str(self.root), "ls-files"], check=True, capture_output=True, text=True).stdout.split()
        for name in tracked:
            (export / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(self.root / name, export / name)
        self.assertEqual(gate.source_files(export), (sorted(tracked), "export"))
        self.assertEqual(gate.check(export), [])
        (export / "docs").mkdir()
        (export / "docs/untracked.md").write_text("Verified VM987.\n", encoding="utf-8")
        (export / "docs/link.md").symlink_to(export / "README.md")
        self.assertEqual(gate.check(export), ["tracked path is not a single regular file: docs/link.md",
                                              "docs/untracked.md:1: " + VM_FINDING])

    def test_an_export_inside_another_checkout_is_still_scanned(self):
        nested = self.root / "export"
        nested.mkdir()
        (nested / "notes.md").write_text("neutral\n", encoding="utf-8")
        self.assertEqual(gate.source_files(nested), (["notes.md"], "export"))

    def test_an_unreadable_git_checkout_is_a_clear_error(self):
        import shutil

        shutil.rmtree(self.root / ".git")
        (self.root / ".git").write_text("gitdir: missing\n", encoding="utf-8")
        with self.assertRaises(gate.SourceTreeError) as raised:
            gate.check(self.root)
        self.assertIn("has .git but git cannot list its files", str(raised.exception))

    def test_task_artifacts_keep_the_other_source_checks(self):
        import subprocess

        (self.root / "ref").mkdir(exist_ok=True)
        (self.root / "ref/invalid.md").write_bytes(b"\xff")
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True, capture_output=True)
        self.assertIn("unreadable tracked text: ref/invalid.md", gate.check(self.root))

    def test_single_version_mismatch_blocks_the_source(self):
        p=self.root/"src/netops/__init__.py"
        p.write_text('__version__ = "9.0.0"\n')
        self.assertIn("installed product version differs from project metadata",gate.check(self.root))

    def test_product_version_series(self):
        import re
        metadata = self.root / "pyproject.toml"
        original = metadata.read_text()
        for version, allowed in (("1.0.0", True), ("1.0.11", True),
                                 ("0.9.9", False), ("1.1.0", False), ("2.0.0", False)):
            with self.subTest(version=version):
                metadata.write_text(re.sub(r'(?m)^version = "[^"]+"$',
                                           'version = "' + version + '"', original))
                (self.root / "src/netops/__init__.py").write_text('__version__ = "' + version + '"\n')
                errors = gate.check(self.root)
                self.assertEqual("product version must be 1.0.x" not in errors, allowed)
                self.assertNotIn("installed product version differs from project metadata", errors)

    def test_engines_cannot_declare_separate_distributions(self):
        p=self.root/"components/netops-core/pyproject.toml"
        p.write_text(p.read_text()+'\n[project]\nname = "separate-package"\nversion = "1.0.0"\n')
        self.assertTrue(any("shared engine identity" in e for e in gate.check(self.root)))

    def test_core_remains_standard_library_only(self):
        p=self.root/"components/netops-core/src/netops_core/__init__.py"
        p.write_text(p.read_text()+"\nimport requests\n")
        self.assertTrue(any("unexpected Core dependency" in e for e in gate.check(self.root)))

    def test_roles_and_plugins_are_checked_by_the_source_gate(self):
        role = self.root / "components/netops-helper/src/netops_helper/adapter.py"
        role.write_text("from netops_core import plugins")
        plugin = self.root / "components/netops-core/src/netops_core/plugins/example/parser.py"
        plugin.parent.mkdir(parents=True)
        plugin.write_text("def load():\n    from .. import other")
        errors = gate.check(self.root)
        for path in (role, plugin):
            self.assertTrue(any(path.name in error for error in errors), errors)

    def test_source_gate_runs_plugin_startup(self):
        plugin = self.root / "components/netops-core/src/netops_core/plugins/example.py"
        plugin.parent.mkdir()
        plugin.write_text("import builtins\ngetattr(builtins, '__import__')('netops_admin')")
        self.assertTrue(any("netops_admin" in error for error in gate.check(self.root)))

    def test_nested_core_modules_cannot_import_third_party_packages(self):
        p=self.root/"components/netops-core/src/netops_core/nested/added.py"
        p.parent.mkdir()
        p.write_text("import requests"+chr(10))
        self.assertTrue(any("unexpected Core dependency" in e for e in gate.check(self.root)))

    def test_core_cannot_import_the_gateway_via_the_shared_product(self):
        p=self.root/"components/netops-core/src/netops_core/__init__.py"
        p.write_text(p.read_text()+chr(10)+"from netops import gateway"+chr(10))
        self.assertIn("Core may import only the shared product version",gate.check(self.root))

    def test_all_engine_versions_come_from_the_product(self):
        p=self.root/"components/netops-helper/src/netops_helper/__init__.py"
        p.write_text('__version__ = "1.0.0"\n')
        self.assertIn("component does not import product version: helper",gate.check(self.root))

    def test_helper_tool_packages_ship_in_the_wheel_without_placeholders(self):
        import subprocess
        base = self.root / "components/netops-helper/src/netops_helper"
        for name in gate.HELPER_TOOL_PACKAGES:
            (base / name).mkdir()
            (base / name / "__init__.py").write_text("TOOLS = {}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True, capture_output=True)
        self.assertEqual(gate.check(self.root), [])
        (base / "history/capture.py").write_text("def run(plan):\n    raise NotImplementedError\n", encoding="utf-8")
        metadata = self.root / "pyproject.toml"
        metadata.write_text(metadata.read_text().replace('"netops_helper.clients", ', ""))
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True, capture_output=True)
        self.assertEqual(gate.check(self.root), [
            "placeholder NotImplementedError in shipped Helper package: "
            "components/netops-helper/src/netops_helper/history/capture.py",
            "Helper tool package is not in the wheel: netops_helper.clients",
        ])

    def test_clean_tree_with_vendored_schemas_passes_and_a_changed_byte_fails(self):
        import shutil, subprocess
        for name in SCHEMA_FILES:
            target = self.root / SCHEMA_DIR / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / SCHEMA_DIR / name, target)
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True, capture_output=True)
        self.assertEqual(gate.check(self.root), [])
        target = self.root / SCHEMA_DIR / "jsf-0.82.schema.json"
        target.write_bytes(target.read_bytes() + b"\n")
        self.assertEqual(gate.check(self.root),
                         ["network or domain material in " + SCHEMA_DIR + "jsf-0.82.schema.json"])
        shutil.copy2(ROOT / SCHEMA_DIR / "jsf-0.82.schema.json", target)
        self.assertEqual(gate.check(self.root), [])
        provenance = self.root / SCHEMA_DIR / "PROVENANCE.json"
        provenance.write_bytes(provenance.read_bytes().replace(b'"unmodified": true', b'"unmodified": false'))
        self.assertEqual(gate.check(self.root),
                         ["network or domain material in " + SCHEMA_DIR + "PROVENANCE.json"])
        shutil.copy2(ROOT / SCHEMA_DIR / "PROVENANCE.json", provenance)
        for extra in (SCHEMA_DIR + "bom-1.8.schema.json", "docs/bom-1.7.schema.json"):
            path = self.root / extra
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / SCHEMA_DIR / "bom-1.7.schema.json", path)
            subprocess.run(["git", "-C", str(self.root), "add", extra], check=True, capture_output=True)
            with self.subTest(extra=extra):
                self.assertEqual(gate.check(self.root), ["network or domain material in " + extra])
            subprocess.run(["git", "-C", str(self.root), "rm", "-q", "--cached", extra], check=True, capture_output=True)
            path.unlink()
        self.assertEqual(gate.check(self.root), [])
        outside = self.root / "outside-bom.json"
        shutil.copy2(ROOT / SCHEMA_DIR / "bom-1.7.schema.json", outside)
        linked = self.root / SCHEMA_DIR / "bom-1.7.schema.json"
        linked.unlink()
        linked.symlink_to(outside)
        errors = gate.check(self.root)
        self.assertIn("tracked path is not a single regular file: " + SCHEMA_DIR + "bom-1.7.schema.json", errors)
        self.assertTrue(errors)

    def test_tracked_source_refuses_symlinks_nul_and_invalid_utf8(self):
        import ipaddress, subprocess
        relative = "docs/source-gate-fixture.md"
        path = self.root / relative
        path.parent.mkdir()
        path.write_text("# public fixture\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", relative],
                       check=True, capture_output=True)
        self.assertEqual(gate.check(self.root), [])
        target = self.root / "src/netops/__init__.py"
        before = target.read_bytes()
        path.unlink()
        path.symlink_to(target)
        try:
            self.assertIn("tracked path is not a single regular file: " + relative,
                          gate.check(self.root))
        finally:
            path.unlink()
        self.assertEqual(target.read_bytes(), before)
        address = str(ipaddress.ip_address(0xC0A80A14))
        for label, data, reason in (
            ("NUL", ("VALUE = 1  # {0}\n".format(address)).encode("utf-16-le"), "NUL in text: "),
            ("UTF8", b"\xff\xfe", "unreadable tracked text: "),
        ):
            with self.subTest(kind=label):
                path.write_bytes(data)
                self.assertIn(reason + relative, gate.check(self.root))
        path.write_text("# public fixture\n", encoding="utf-8")
        self.assertEqual(gate.check(self.root), [])

class ReleaseVersionText(unittest.TestCase):
    def setUp(self):
        import tomllib
        self.version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        self.readme = (ROOT / "README.md").read_text(encoding="utf-8")
    def test_current_readme_matches_the_version(self):
        self.assertEqual(gate.readme_version_errors(self.readme, self.version), [])
    def test_readme_of_another_release_is_refused(self):
        v = self.version
        for old, new in (("This README describes NetOps " + v + ",", "This README describes NetOps 0.9.9,"),
                         ("releases/download/v" + v + "/", "releases/download/v0.9.9/"),
                         ("netops-" + v + "-SHA256SUMS", "netops-0.9.9-SHA256SUMS"),
                         ("**Acceptance of " + v + ":**", "**Acceptance of 0.9.9:**")):
            with self.subTest(old=old):
                self.assertIn(old, self.readme)
                self.assertTrue(gate.readme_version_errors(self.readme.replace(old, new, 1), v))

TESTED = ("**Tested for NetOps %s (2026-01-02)** against a build.\n\n| Client | Version | Platform | Model | Result |\n"
          "|---|---|---|---|---|\n| Codex CLI | 1 | Linux | default | PASS |\n")
PENDING = ("**NetOps %s:** client acceptance with Codex CLI and Claude Code is pending. "
           "It runs on the release candidate image before the maintainer signs the release checksum list. "
           "The results will be published in the [release notes](release/notes-%s.md#acceptance).\n")
SIGNED = ("**NetOps %s:** the client acceptance results with Codex CLI and Claude Code are the signed acceptance reports "
          "(`acceptance-*.json`) of the release, covered by `netops-%s-SHA256SUMS`.\n")

def blocking(errors):
    """Findings that block before the freeze: release-state text (DK1) only reports until then."""
    return [error for error in errors if not gate.reported_finding(error)]

class ReleaseSupportText(unittest.TestCase):
    def setUp(self):
        self.readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.verified = (ROOT / "docs/verified-support.md").read_text(encoding="utf-8")
        self.version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        self.live_lines = [line for line in gate.LIVE_LINE.finditer(self.verified) if line.group(1) == self.version]
        if not self.live_lines:
            # the guide names the release whose device verification it carries; that is not always the predecessor
            named = re.search(r"The NetOps (\S+) device verification results apply to that release", self.verified)
            evidence = named.group(1) if named else None
            self.live_lines = [line for line in gate.LIVE_LINE.finditer(self.verified) if line.group(1) == evidence]
        # as check_source.check: the pending-acceptance line is accepted only when the release notes exist
        self.notes_exist = (ROOT / f"release/notes-{self.version}.md").is_file()
    def test_current_support_text_names_the_live_verification(self):
        self.assertTrue(self.live_lines, "No dated live verification for the release or its predecessor")
        self.assertEqual(blocking(gate.support_errors(self.readme, self.verified, self.version, self.notes_exist)), [])
        self.assertEqual(gate.support_errors(self.readme, self.verified, self.version), [])

    def test_reference_to_the_newest_dated_verification_needs_no_row_for_the_release_in_between(self):
        measurement = "Live verification of NetOps 1.0.14 on 2026-01-02: FortiOS 8.0.2 build0251."
        reference = ("The NetOps 1.0.14 device verification results apply to that release and to the documented "
                     "firmware builds and operations. Live device verification of NetOps 1.0.16 is unconfirmed.")
        readme = ("## Supported devices and firmware\n\n| Platform | Documented scope |\n|---|---|\n"
                  "| FortiOS | 8.0.2 build0251 |\n\n" + reference + "\n\n" + measurement + "\n\n"
                  "## Next\n\n#### Tested MCP clients\n\n" + SIGNED % ("1.0.16", "1.0.16"))
        verified = "Live verification of NetOps 1.0.14."
        self.assertEqual(gate.support_errors(readme, verified, "1.0.16"), [])
        # The claim needs the dated line of the release it names, an older release is not named by a newer line.
        self.assertTrue(gate.support_errors(readme.replace(measurement, ""), verified, "1.0.16"))
        self.assertTrue(gate.support_errors(readme.replace("NetOps 1.0.14 device", "NetOps 1.0.13 device"), verified, "1.0.16"))
        newer = measurement.replace("1.0.14", "1.0.15")
        self.assertTrue(gate.support_errors(readme.replace(measurement, measurement + "\n\n" + newer), verified, "1.0.16"))

    def test_carrying_forward_does_not_reach_over_a_release_without_a_measurement(self):
        measurement = "Live verification of NetOps 1.0.14 on 2026-01-02: FortiOS 8.0.2 build0251."
        series, patch = self.version.rsplit(".", 1)
        for version, earlier in (("1.0.16", "1.0.14"), (self.version, f"{series}.{int(patch) - 2}")):
            with self.subTest(version=version):
                reference = f"NetOps {version} carries forward the device verification of NetOps {earlier}."
                readme = ("## Supported devices and firmware\n\n| Platform | Documented scope |\n|---|---|\n"
                          "| FortiOS | 8.0.2 build0251 |\n\n" + reference + "\n\n" + measurement.replace("1.0.14", earlier) + "\n\n"
                          "## Next\n\n#### Tested MCP clients\n\n" + SIGNED % (version, version))
                verified = f"Live verification of NetOps {earlier}."
                self.assertIn("README has no live verification of NetOps " + version, gate.support_errors(readme, verified, version))
                history = (f"The NetOps {earlier} device verification results apply to that release and to the documented "
                           f"firmware builds and operations. Live device verification of NetOps {version} is unconfirmed.")
                mixed = readme.replace(reference, history + "\n\n" + reference)
                self.assertIn("README has no live verification of NetOps " + version,
                              gate.support_errors(mixed, verified, version))

    def test_reference_to_predecessor_requires_its_evidence(self):
        references = (
            "NetOps 1.0.15 carries forward the device verification of NetOps 1.0.14.",
            "The NetOps 1.0.14 device verification results apply to that release and to the documented "
            "firmware builds and operations. Live device verification of NetOps 1.0.15 is unconfirmed.",
        )
        measurement = "Live verification of NetOps 1.0.14 on 2026-01-02: FortiOS 8.0.2 build0251."
        for reference in references:
            with self.subTest(reference=reference):
                readme = ("## Supported devices and firmware\n\n| Platform | Documented scope |\n|---|---|\n"
                          "| FortiOS | 8.0.2 build0251 |\n\n" + reference + "\n\n" + measurement + "\n\n"
                          "## Next\n\n#### Tested MCP clients\n\n" + SIGNED % ("1.0.15", "1.0.15"))
                verified = "Live verification of NetOps 1.0.14."
                self.assertEqual(gate.support_errors(readme, verified, "1.0.15"), [])
                for stale in (readme.replace(reference, ""), readme.replace(measurement, ""),
                              readme.replace("build0251.", "build99999.")):
                    self.assertTrue(gate.support_errors(stale, verified, "1.0.15"))
                self.assertTrue(gate.support_errors(readme, "", "1.0.15"))

    def test_reference_names_the_release_that_holds_the_evidence(self):
        # The device verification may be older than the predecessor: the text names its real release.
        reference = ("The NetOps 1.0.13 device verification results apply to that release and to the documented "
                     "firmware builds and operations. Live device verification of NetOps 1.0.15 is unconfirmed.")
        measurement = "Live verification of NetOps 1.0.13 on 2026-01-02: FortiOS 8.0.2 build0251."
        readme = ("## Supported devices and firmware\n\n| Platform | Documented scope |\n|---|---|\n"
                  "| FortiOS | 8.0.2 build0251 |\n\n" + reference + "\n\n" + measurement + "\n\n"
                  "## Next\n\n#### Tested MCP clients\n\n" + SIGNED % ("1.0.15", "1.0.15"))
        verified = "Live verification of NetOps 1.0.13."
        self.assertEqual(gate.support_errors(readme, verified, "1.0.15"), [])
        for label, stale in (("no measurement", readme.replace(measurement, "")),
                             ("the release itself", readme.replace("NetOps 1.0.13 device", "NetOps 1.0.15 device")),
                             ("a later release", readme.replace("NetOps 1.0.13 device", "NetOps 1.0.16 device")),
                             ("guide without the release", None)):
            with self.subTest(label=label):
                if stale is None:
                    self.assertTrue(gate.support_errors(readme, "Live verification of NetOps 1.0.14.", "1.0.15"))
                else:
                    self.assertTrue(gate.support_errors(stale, verified, "1.0.15"))

    def test_stale_or_incomplete_support_text_is_refused(self):
        # A synthetic section, so that the mutations do not depend on how many live lines and platforms
        # the current README names; the current README itself is checked by the test above.
        v = self.version
        line = "Live verification of NetOps %s on 2026-01-02: FortiOS 8.0.2 build0251 and FortiADC 7.6.7 build0676." % v
        readme = ("## Supported devices and firmware\n\n| Platform | Documented scope |\n|---|---|\n"
                  "| FortiOS | 8.0.2 build0251 |\n| FortiADC | FortiADC-KVM 7.6.7 build0676 |\n\n" + line + "\n\n"
                  "## Next\n\n#### Tested MCP clients\n\n" + TESTED % v)
        verified = "Live verification of NetOps %s." % v
        self.assertEqual(gate.support_errors(readme, verified, v), [])
        build, first, last = "build0251", "8.0.2 build0251", "7.6.7 build0676"
        mcp = readme.index("#### Tested MCP clients")
        for label, changed, verified_text in (
                ("no live line", readme.replace(line + "\n", "", 1), verified),
                ("other release", readme.replace(line, line.replace(v, "0.9.9", 1), 1), verified),
                ("build outside table", readme.replace(line, line.replace(build, "build99999", 1), 1), verified),
                ("wrong version same build", readme.replace(line, line.replace(first, "9.9.9 " + build, 1), 1), verified),
                ("build of another platform", readme.replace(line, line.replace(last, last.split()[0] + " " + build, 1), 1), verified),
                ("build without version", readme.replace(line, line.replace(first, build, 1), 1), verified),
                ("verified-support stale", readme, verified.replace("NetOps " + v, "NetOps 0.9.9")),
                ("MCP clients stale", readme[:mcp] + readme[mcp:].replace("NetOps " + v, "NetOps 0.9.9"), verified)):
            with self.subTest(label=label):
                self.assertNotEqual(changed + verified_text, readme + verified)
                self.assertTrue(gate.support_errors(changed, verified_text, v))
    def test_client_acceptance_states(self):
        v = self.version
        base = ("## Supported devices and firmware\n\n| Platform | Documented scope |\n|---|---|\n"
                "| FortiOS | 8.0.2 build0251 |\n\n"
                "Live verification of NetOps %s on 2026-01-02: FortiOS 8.0.2 build0251.\n\n## Next\n\n#### Tested MCP clients\n\n" % v)
        verified = "Live verification of NetOps %s." % v
        def errors(clients, notes=True, version=v):
            return gate.support_errors(base + clients, verified, version, notes)
        for label, clients, notes, ok in (
                ("result table", TESTED % v, False, True),
                ("pending line", PENDING % (v, v), True, False),
                ("pending line, no notes file", PENDING % (v, v), False, False),
                ("signed reports statement", SIGNED % (v, v), False, True),
                ("signed reports statement of another version", SIGNED % ("0.9.9", "0.9.9"), True, False),
                ("signed reports statement without the checksum list", (SIGNED % (v, v)).replace("netops-" + v + "-SHA256SUMS", "the checksum list"), True, False),
                ("signed reports statement with a promise", (SIGNED % (v, v)).replace("are the signed", "will be published as the signed"), True, False),
                ("both", TESTED % v + "\n" + PENDING % (v, v), True, False),
                ("neither", "For NetOps %s, no client application was tested.\n" % v, True, False),
                ("table without result row", TESTED.split("|---")[0] % v, True, False),
                ("pending line of another version", PENDING % ("0.9.9", "0.9.9"), True, False),
                ("pending line altered", (PENDING % (v, v)).replace("is pending", "passed"), True, False),
                ("empty Result cell", (TESTED % v).replace("| PASS |", "| |"), True, False),
                ("row of empty cells only", (TESTED % v).replace("| Codex CLI | 1 | Linux | default | PASS |", "| | | | | |"), True, False),
                ("result not PASS or FAIL", (TESTED % v).replace("| PASS |", "| skipped |"), True, False),
                ("result only outside the Result column", (TESTED % v).replace("| Codex CLI | 1 | Linux | default | PASS |",
                                                                               "| PASS | 1 | Linux | default | |"), True, False),
                ("Result column moved, filled", (TESTED % v).replace("| Client | Version | Platform | Model | Result |",
                    "| Result | Client | Version | Platform | Model |").replace("| Codex CLI | 1 | Linux | default | PASS |",
                    "| PASS: 9 calls | Codex CLI | 1 | Linux | default |"), True, True),
                ("Result PASS with detail", (TESTED % v).replace("| PASS |", "| PASS: Helper role, 9 calls matched |"), True, True),
                ("Result FAIL", (TESTED % v).replace("| PASS |", "| FAIL: wrong token accepted |"), True, True),
                ("one filled row among empty ones", (TESTED % v) + "| Claude Code | 2 | Linux | default | |\n", True, True),
                ("table without Result column", (TESTED % v).replace("| Result |", "| Outcome |"), True, False)):
            with self.subTest(label=label):
                result = errors(clients, notes)
                self.assertEqual(result == [], ok, result)
        self.assertTrue(any("claims and defers" in e for e in errors(TESTED % v + PENDING % (v, v))))
        # the former pending line is release-state text: it reports until the freeze and blocks a release afterwards
        self.assertEqual([gate.reported_finding(e) for e in errors(PENDING % (v, v))], [True])
        self.assertIn("README Tested MCP clients for " + v + " has no client result",
                      errors((TESTED % v).replace("| PASS |", "| |")))
    def test_current_readme_names_the_signed_client_reports(self):
        self.assertEqual(gate.support_errors(self.readme, self.verified, self.version), [])
        signed = next(line for line in gate.section(self.readme, "## Verification and release").splitlines()
                      if gate.signed_reports_line(line, self.version))
        changed = self.readme.replace(signed, re.sub(r"\bsigned\b ", "", signed, count=1), 1)
        self.assertTrue(any("signed client acceptance reports" in finding
                            for finding in gate.support_errors(changed, self.verified, self.version)))

    def test_dated_device_verification_is_checked_in_the_support_guide(self):
        self.assertTrue(self.live_lines)
        evidence_version = self.live_lines[0].group(1)
        end = self.live_lines[0].end()
        wrong_build = "FortiOS 8.0.2 build99999"
        for changed, finding in (
            (gate.LIVE_LINE.sub(lambda line: "" if line.group(1) == evidence_version else line.group(), self.verified),
             f"docs/verified-support.md has no live verification of NetOps {self.version}"),
            (self.verified[:end] + f" {wrong_build}." + self.verified[end:],
             f"docs/verified-support.md live verification names {wrong_build} outside the README platform table"),
        ):
            with self.subTest(finding=finding):
                self.assertNotEqual(changed, self.verified)
                self.assertIn(finding, gate.support_errors(self.readme, changed, self.version))

    def test_support_text_is_checked_only_for_a_release(self):
        import shutil, subprocess, tempfile
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        files = ["pyproject.toml", "src/netops/__init__.py", "scripts/check_release.py", "README.md", "docs/verified-support.md", "release/support-evidence.json",
                 ".github/workflows/ci.yml", ".github/workflows/candidate.yml", ".github/workflows/codeql.yml"]
        for role in ("core", "helper", "auditor", "admin"):
            files += ["components/netops-" + role + "/pyproject.toml", "components/netops-" + role + "/src/netops_" + role + "/__init__.py"]
        for name in files:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, root / name)
        summary = gate.section(self.readme, "## Supported platforms")
        self.assertTrue(summary)
        changed = self.readme.replace(summary, summary.replace("**Tested MCP clients.**", "**MCP clients.**", 1))
        self.assertNotEqual(changed, self.readme)
        (root / "README.md").write_text(changed, encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
        section_errors = lambda errors: [e for e in errors if "platform summary differs" in e]
        self.assertEqual(section_errors(gate.check(root, release=False)), [])
        released = gate.check(root, release=True)
        self.assertTrue(section_errors(released))
        # This tree lacks the role registries of the code: the gate reports that, next to the summary finding.
        self.assertTrue(any(e.startswith("role registry unreadable: Helper registry unreadable:") for e in released),
                        released)

class GeneratedOutputs(unittest.TestCase):
    def test_generator_cannot_leave_untracked_files_in_checkout(self):
        import shutil, subprocess, sys

        with TemporaryDirectory() as work:
            root = Path(work)
            shutil.copytree(ROOT / "release", root / "release")
            for name in ("README.md", "docs", "components", "src", "pyproject.toml"):
                (root / name).symlink_to(ROOT / name)
            with (root / "release/support_records.py").open("a") as script:
                script.write('\nPath("release/unexpected.json").touch()\n')
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            result = subprocess.run([sys.executable, "-B", "release/check_generated.py"],
                                    cwd=root, capture_output=True, text=True)
            self.assertTrue((root / "release/unexpected.json").is_file(), result.stderr)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("untracked", result.stderr)

    def test_each_output_must_match_both_the_other_run_and_the_checkout_byte_for_byte(self):
        spec = importlib.util.spec_from_file_location("generated", ROOT / "release/check_generated.py")
        generated = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generated)
        with TemporaryDirectory() as work:
            first, second = Path(work) / "first", Path(work) / "second"
            files = ("release/support-evidence.json", "release/support-details.md", "README.md",
                     "docs/verified-support.md", "components/netops-helper/docs/query-catalog.md")
            for name in files:
                for directory in (first, second):
                    path = directory / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes((ROOT / name).read_bytes())
            generated.compare(first, second)
            for name in files:
                with self.subTest(name=name):
                    original = (ROOT / name).read_bytes()
                    changed = original.replace(b"\n", b"\r\n")
                    try:
                        (second / name).write_bytes(changed)
                        with self.assertRaisesRegex(ValueError, "runs differ"):
                            generated.compare(first, second)
                        (first / name).write_bytes(changed)
                        with self.assertRaisesRegex(ValueError, "checkout differs"):
                            generated.compare(first, second)
                    finally:
                        for directory in (first, second):
                            (directory / name).write_bytes(original)


class GeneratedSupportRoles(unittest.TestCase):
    """The source gate checks the README roles against the evidence and the role registries of the code."""
    REGISTRY_FILES = ("components/netops-admin/src/netops_admin/mcp_server.py",
                      "components/netops-admin/src/netops_admin/profiles.py")
    # The Helper probe also reads shared redaction rules from the product.
    LINKED_SOURCES = ("src", "components/netops-core/src", "components/netops-helper/src",
                      "components/netops-auditor/src")

    def tree(self, change):
        """A tree whose README and support guide are regenerated from changed evidence, so only the roles differ."""
        import shutil
        spec = importlib.util.spec_from_file_location("support_matrix_roles", ROOT / "release/support_matrix.py")
        matrix = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(matrix)
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for name in ("README.md", "docs/verified-support.md") + self.REGISTRY_FILES:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, root / name)
        for source in self.LINKED_SOURCES:
            link = root / source
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(ROOT / source, target_is_directory=True)
        data = json.loads((ROOT / "release/support-evidence.json").read_text(encoding="utf-8"))
        change({row["platform"]: row for row in data["devices"]["rows"]}, data)
        (root / "release").mkdir()
        (root / "release/support-evidence.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        for name, text in matrix.render_documents(root, data).items():
            (root / name).write_text(text, encoding="utf-8")
        return root

    def test_current_tree_has_no_role_findings(self):
        self.assertEqual(gate.generated_support_errors(ROOT), [])

    def test_omitted_role_that_the_code_registers_and_evidence_records_is_refused(self):
        def omit(rows, data):
            rows["Arista EOS"]["roles"].remove("Admin")
            rows["Cisco NX-OS"]["roles"].remove("Auditor")
        errors = gate.generated_support_errors(self.tree(omit))
        self.assertIn("Arista EOS: Admin is missing despite live evidence", errors)
        self.assertIn("Arista EOS: the product registers Admin (eos) but the overview omits it", errors)
        self.assertIn("Cisco NX-OS: the product registers Auditor (cisco-nxos) but the overview omits it", errors)
        self.assertFalse(any("platform summary differs" in error for error in errors))

    def test_role_without_evidence_or_registration_is_refused(self):
        def invent(rows, data):
            # FortiSwitch shows Auditor; remove its evidence and registry mapping to exercise both findings.
            rows["FortiSwitch"]["registry"]["Auditor"] = []
            data["evidence"] = [row for row in data["evidence"] if row["function"].get("profile") != "fortiswitch"]
        errors = gate.generated_support_errors(self.tree(invent))
        self.assertIn("FortiSwitch: Auditor has no live or replay evidence on the listed builds", errors)
        self.assertIn("FortiSwitch: Auditor is shown but the code registers no Auditor platform for it", errors)

    def test_registered_platform_without_an_overview_row_is_refused(self):
        def unmap(rows, data):
            rows["Extreme Fabric Engine (VOSS)"]["registry"]["Admin"] = []
        errors = gate.generated_support_errors(self.tree(unmap))
        self.assertIn("the code registers Admin platform fabric_engine, but no overview row names it", errors)
        self.assertIn("Extreme Fabric Engine (VOSS): Admin is shown but the code registers no Admin platform for it", errors)
        self.assertIn("Extreme Fabric Engine (VOSS): Admin evidence fabric_engine.admin.preflight exercises fabric_engine, "
                      "which the row does not map", errors)

    def test_changed_build_is_refused_even_when_both_documents_are_regenerated(self):
        """Changing only the shown EOS build, or the build and the catalogue, cannot pass with evidence on the old build."""
        def shown(rows, data):
            rows["Arista EOS"]["firmware"][0]["version"] = "4.37.0F"
        def recorded(rows, data):
            rows["Arista EOS"]["firmware"][0].update(version="4.37.0F", builds={"ceoslab": ["4.37.0F"]})
            data["platforms"]["ceoslab"]["builds"].append("4.37.0F")
        errors = gate.generated_support_errors(self.tree(shown))
        self.assertIn("Arista EOS: tested firmware cEOSLab 4.37.0F shows 4.37.0F, but the recorded ceoslab build is 4.36.1F",
                      errors)
        self.assertFalse(any("platform summary differs" in error or "role table differs" in error for error in errors))
        errors = gate.generated_support_errors(self.tree(recorded))
        for role in ("Helper", "Auditor", "Admin"):
            self.assertIn(f"Arista EOS: {role} has no live or replay evidence on the listed builds", errors)
        self.assertFalse(any("platform summary differs" in error or "role table differs" in error for error in errors))
        # The regenerated cells themselves state that nothing verifies the new build.
        readme = (self.tree(recorded) / "README.md").read_text(encoding="utf-8")
        self.assertRegex(readme, r"\| Arista EOS \| not verified live[⁰-⁹¹²³]+ \| not verified live[⁰-⁹¹²³]+ \| "
                                 r"not verified live[⁰-⁹¹²³]+ \| cEOSLab 4.37.0F \|")
        self.assertIn("Arista EOS Helper: no recorded evidence on cEOSLab 4.37.0F.", readme)

    def test_added_build_requires_live_or_replay_evidence_on_that_platform(self):
        version = "4.37.0F"

        def add_build(rows, data):
            rows["Arista EOS"]["firmware"].append({
                "label": "cEOSLab", "version": version, "builds": {"ceoslab": [version]},
            })
            data["platforms"]["ceoslab"]["builds"].append(version)

        def add_evidence(rows, data, kind, build):
            add_build(rows, data)
            record = next(record for record in data["evidence"]
                          if record.get("build", {}).get("ceoslab") and record["function"].get("table"))
            data["evidence"].append(dict(record, id="eos.helper.extra-build", kind=[kind],
                                         build={"ceoslab": [build]}))

        finding = f"Arista EOS: tested firmware cEOSLab {version} has no live or replay evidence for ceoslab build {version}"
        scenarios = (
            ("no evidence", add_build, [finding]),
            ("unit evidence only", lambda rows, data: add_evidence(rows, data, "unit", version), [finding]),
            ("live evidence without an exact build", lambda rows, data: add_evidence(rows, data, "live", None), [finding]),
            ("replay for one role", lambda rows, data: add_evidence(rows, data, "replay", version), []),
        )
        for scenario, change, expected in scenarios:
            with self.subTest(scenario=scenario):
                root = self.tree(change)
                self.assertIn(f"cEOSLab {version}", (root / "README.md").read_text(encoding="utf-8"))
                self.assertEqual(gate.generated_support_errors(root), expected)

    def test_omitted_row_is_refused_even_when_another_row_maps_its_registry_key(self):
        """FortiSwitch shares the Admin key fortios with FortiOS; dropping its whole row is still a finding."""
        def drop(rows, data):
            data["devices"]["rows"].remove(rows["FortiSwitch"])
        root = self.tree(drop)
        errors = gate.generated_support_errors(root)
        self.assertIn("platform fortiswitch-108e of the platform catalogue has no row and no reason in devices.unlisted", errors)
        self.assertIn("platform fortiswitch-224e-poe of the platform catalogue has no row and no reason in devices.unlisted",
                      errors)
        self.assertNotIn("| FortiSwitch |", (root / "README.md").read_text(encoding="utf-8"))

    def test_hand_edited_role_cell_is_refused(self):
        """Marking the IOS / IOS XE Auditor as live in the README alone differs from the evidence and the guide."""
        def replay_only(rows, data):
            for record in data["evidence"]:
                if record["function"].get("profile") == "cisco_xe" and "iol-l2-xe" in (record.get("build") or {}):
                    record["kind"] = ["replay"]

        root = self.tree(replay_only)
        self.assertEqual(gate.generated_support_errors(root), [])
        readme = (root / "README.md").read_text(encoding="utf-8")
        row = next(line for line in readme.splitlines() if line.startswith("| Cisco IOS / IOS XE |"))
        cell = row.split(" | ")[2]
        self.assertTrue(cell.startswith("not verified live"), row)
        columns = row.split(" | ")
        columns[2] = "✓"
        (root / "README.md").write_text(readme.replace(row, " | ".join(columns)), encoding="utf-8")
        errors = gate.generated_support_errors(root)
        self.assertTrue(any("platform summary differs" in error for error in errors), errors)
        self.assertIn("README.md and docs/verified-support.md: the role tables are not identical", errors)


class ReleaseStateText(unittest.TestCase):
    """DK1: the release texts of the current version do not describe its release as pending or future."""
    V = "1.0.42"
    PHRASES = (
        ("pending", "The client acceptance is pending."),
        ("pending", "Its pending acceptance runs later."),
        ("will be published", "The results will be published in the notes."),
        ("results will be", "Its results will be the acceptance reports."),
        ("prepared for release", "the source version prepared for release."),
        ("until then", "until then this section asserts nothing."),
        ("to be added", "The client table is to be added."),
        ("runs on the release candidate", "The acceptance runs once on the release candidate image."),
        ("before the maintainer signs", "It runs before the maintainer signs the list."),
        ("asserts no result", "This section asserts no acceptance result."),
    )

    def test_every_phrase_is_refused_on_a_line_about_the_current_version(self):
        for label, sentence in self.PHRASES:
            for relative in ("README.md", "docs/testing-1.0.md", "docs/verified-support.md"):
                with self.subTest(label=label, relative=relative):
                    text = "# Title\n\n- **Acceptance of %s:** %s\n" % (self.V, sentence)
                    errors = gate.release_state_errors(relative, text, self.V)
                    self.assertIn(f"{relative}:3: release-state text ({label}) about NetOps {self.V}", errors)
                    self.assertTrue(all(gate.reported_finding(error) for error in errors))
                    self.assertNotIn(sentence.lower(), " ".join(errors).lower())

    def test_permanent_statements_pass(self):
        for relative, text in (
                ("README.md", "This README describes NetOps %s.\n" % self.V),
                ("README.md", SIGNED % (self.V, self.V)),
                ("docs/testing-1.0.md", "- **Acceptance of %s:** the signed acceptance reports (`acceptance-*.json`) record the results.\n" % self.V),
                ("release/notes-%s.md" % self.V, "## Acceptance\n\nThe signed acceptance reports of %s record the client results.\n" % self.V),
                # a technical use of the word in a current section
                ("docs/verified-support.md", "## NetOps %s\n\nNo `rollback pending` row and no timer was pending.\n" % self.V)):
            with self.subTest(relative=relative, text=text[:40]):
                self.assertEqual(gate.release_state_errors(relative, text, self.V), [])

    def test_historical_sections_and_lines_stay_as_written(self):
        old = "1.0.41"  # an earlier release of the product series 1.0.x
        cases = (
            ("docs/verified-support.md", "## Live verification of NetOps %s\n\nThe acceptance is pending.\n" % old),
            ("docs/testing-1.0.md", "## Release verification\n\n- **Acceptance of %s:** the acceptance is pending.\n" % old),
            ("docs/testing-1.0.md", "## Release verification\n\nThe acceptance is pending.\n"),
            ("README.md", "## History\n\nNetOps %s was prepared for release.\n" % old),
            ("README.md", "## Earlier releases (%s)\n\nThe results will be published.\n" % old),
            ("release/notes-%s.md" % old, "The results will be published.\n"),
        )
        for relative, text in cases:
            with self.subTest(relative=relative, text=text[:50]):
                self.assertEqual(gate.release_state_errors(relative, text, self.V), [])
        # the current version in the heading of a section brings its lines into scope
        text = "## Admin profiles in NetOps %s\n\nThe live verification is pending.\n" % self.V
        self.assertEqual(gate.release_state_errors("docs/verified-support.md", text, self.V),
                         ["docs/verified-support.md:3: release-state text (pending) about NetOps " + self.V])
        # README describes the current release: a line without a version is current outside historical sections
        self.assertEqual(gate.release_state_errors("README.md", "## Status\n\nThe results will be published.\n", self.V),
                         ["README.md:3: release-state text (will be published) about NetOps " + self.V,
                          "README.md:3: release-state text (results will be) about NetOps " + self.V])
        # the whole release notes of the current version are current
        self.assertTrue(gate.release_state_errors("release/notes-%s.md" % self.V, "Until then nothing.\n", self.V))

    def finding(self, relative, number, label):
        return f"{relative}:{number}: release-state text ({label}) about NetOps {self.V}"

    def test_a_line_break_does_not_hide_the_release_state_of_a_paragraph(self):
        v, old = self.V, "1.0.41"
        for relative in ("docs/testing-1.0.md", "docs/verified-support.md"):
            with self.subTest(relative=relative):
                # the version in the first line of a paragraph, the release state on its continuation line
                text = "## Release verification\n\nThe acceptance of NetOps %s\nis pending.\n" % v
                self.assertEqual(gate.release_state_errors(relative, text, v), [self.finding(relative, 4, "pending")])
                # a phrase split by the line break, the line of its start
                text = ("## Release verification\n\nThe acceptance of NetOps %s runs on the\nrelease candidate image; the results\n"
                        "will be published\nlater.\n" % v)
                self.assertEqual(gate.release_state_errors(relative, text, v), [
                    self.finding(relative, 3, "runs on the release candidate"), self.finding(relative, 4, "results will be"),
                    self.finding(relative, 5, "will be published")])
                # a list item and its indented continuation lines are one block
                text = "## Release verification\n\n- **NetOps %s:** the Admin\n  measurement is\n  pending.\n- Other.\n" % v
                self.assertEqual(gate.release_state_errors(relative, text, v), [self.finding(relative, 4, "pending")])
                # a quoted paragraph keeps its quote markers on the continuation line
                text = "## Release verification\n\n> NetOps %s: the results will\n> be published.\n" % v
                self.assertEqual(gate.release_state_errors(relative, text, v), [
                    self.finding(relative, 3, "will be published"), self.finding(relative, 3, "results will be")])
                # the same wrapped texts about an earlier release stay as written
                for historical in ("## Release verification\n\nThe acceptance of NetOps %s\nis pending.\n" % old,
                                   "## Release verification\n\n- **NetOps %s:** passed.\n- **NetOps %s:** the acceptance is\n"
                                   "  pending.\n" % (v, old),
                                   "## Release verification\n\nNetOps %s passed.\n\nThe next acceptance is pending.\n" % v):
                    self.assertEqual(gate.release_state_errors(relative, historical, v), [], historical)
        # README: a paragraph that names an earlier release is historical on each of its lines
        text = "## History\n\nNetOps %s was\nprepared for release, and its results\nwill be published.\n" % old
        self.assertEqual(gate.release_state_errors("README.md", text, v), [])

    def test_a_subheading_without_a_version_stays_in_its_section(self):
        v, old = self.V, "1.0.41"
        # the current section reaches into its subheadings
        for relative in ("docs/testing-1.0.md", "docs/verified-support.md"):
            with self.subTest(relative=relative):
                text = "## NetOps %s\n\n### Admin tables\n\nThe live verification is pending.\n" % v
                self.assertEqual(gate.release_state_errors(relative, text, v), [self.finding(relative, 5, "pending")])
                text = "## NetOps %s\n\n### Admin tables\n\n#### FortiOS\n\n- The results\n  will be published.\n" % v
                self.assertEqual(gate.release_state_errors(relative, text, v), [
                    self.finding(relative, 7, "results will be"), self.finding(relative, 8, "will be published")])
                # a sibling section without a version leaves the current section
                text = "## NetOps %s\n\nPassed.\n\n## Release verification\n\nThe acceptance is pending.\n" % v
                self.assertEqual(gate.release_state_errors(relative, text, v), [])
        # an earlier release in README: its subheadings stay historical
        text = "# NetOps\n\n## Changes in %s\n\n### Details\n\nThe results will be published.\n" % old
        self.assertEqual(gate.release_state_errors("README.md", text, v), [])
        # a README section after it that names no version is current again
        text += "\n## Status\n\nThe results\nwill be published.\n"
        self.assertEqual(gate.release_state_errors("README.md", text, v), [
            self.finding("README.md", 11, "results will be"), self.finding("README.md", 12, "will be published")])

    def test_an_indented_heading_supplies_the_version_to_its_subheading(self):
        relative = "docs/testing-1.0.md"
        for indent in range(4):
            with self.subTest(indent=indent):
                text = (" " * indent + "## NetOps 1.0.13\n\n"
                        "### Admin verification\n\nThe acceptance is pending.\n")
                self.assertEqual(gate.release_state_errors(relative, text, "1.0.13"),
                                 [f"{relative}:5: release-state text (pending) about NetOps 1.0.13"])

    def test_a_quote_can_start_immediately_after_a_paragraph(self):
        relative = "docs/testing-1.0.md"
        for gap in ("", "\n"):
            with self.subTest(gap=gap):
                text = ("## Release verification\n\nThe archived sandbox refresh is pending.\n"
                        + gap + "> NetOps 1.0.13 passed all acceptance checks.\n")
                self.assertEqual(gate.release_state_errors(relative, text, "1.0.13"), [])

    def test_a_release_run_reports_until_the_freeze_and_blocks_afterwards(self):
        import shutil, subprocess, tempfile
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        files = ["pyproject.toml", "src/netops/__init__.py", "scripts/check_release.py", "README.md", "docs/verified-support.md", "release/support-evidence.json",
                 ".github/workflows/ci.yml", ".github/workflows/candidate.yml", ".github/workflows/codeql.yml"]
        for role in ("core", "helper", "auditor", "admin"):
            files += ["components/netops-" + role + "/pyproject.toml", "components/netops-" + role + "/src/netops_" + role + "/__init__.py"]
        for name in files:
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, root / name)
        import tomllib
        version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        notes = root / ("release/notes-" + version + ".md")
        notes.parent.mkdir(parents=True, exist_ok=True)
        notes.write_text("# NetOps %s\n\n## Acceptance\n\nThe signed acceptance reports record the results.\n" % version, encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
        state = lambda errors: [e for e in errors if "release-state text" in e and e.startswith("release/notes-")]
        self.assertEqual(state(gate.check(root, release=True)), [])
        notes.write_text(notes.read_text(encoding="utf-8") + "The client results will be published later.\n", encoding="utf-8")
        expected = ["release/notes-%s.md:6: release-state text (will be published) about NetOps %s" % (version, version),
                    "release/notes-%s.md:6: release-state text (results will be) about NetOps %s" % (version, version)]
        self.assertEqual(state(gate.check(root, release=True)), expected)
        reports = []
        self.assertEqual(state(gate.check(root, release=True, until_freeze=True, reports=reports)), [])
        self.assertEqual(state(reports), expected)
        self.assertEqual(state(gate.check(root)), [])

POST_RELEASE = ROOT / "release/tests/fixtures/post-release-1.0.13"

class PostReleaseTexts(unittest.TestCase):
    """DK1 with the published texts of 1.0.13 after the release (fixtures, see their PROVENANCE.md)."""
    V = "1.0.13"
    NOTES = "release/notes-1.0.13.md"
    TAGGED = (("until then", 20), ("runs on the release candidate", 20), ("before the maintainer signs", 20),
              ("asserts no result", 20))

    def setUp(self):
        self.notes = (POST_RELEASE / "notes-1.0.13.md").read_text(encoding="utf-8")
        self.readme = (POST_RELEASE / "README.md").read_text(encoding="utf-8")
        self.update = self.notes.index("## Post-release update (2026-11-24)")
        self.result = next(line for line in self.notes.splitlines() if line.startswith("**Acceptance result.**"))

    def findings(self, pairs, relative=None):
        return ["%s:%d: release-state text (%s) about NetOps %s" % (relative or self.NOTES, number, label, self.V)
                for label, number in pairs]

    def test_a_dated_update_with_the_result_makes_the_tagged_acceptance_historical(self):
        self.assertEqual(gate.release_state_errors(self.NOTES, self.notes, self.V), [])
        # the tagged text that the update replaces is the placeholder of line 20
        self.assertEqual(gate.release_state_errors(self.NOTES, self.notes[:self.update], self.V), self.findings(self.TAGGED))

    def test_the_placeholder_section_without_a_valid_update_is_refused(self):
        statement = "The text above is the release text as tagged and is not changed; where the two differ, this section applies."
        self.assertIn(statement, self.notes)
        for label, notes in (
                ("no update", self.notes[:self.update]),
                ("undated heading", self.notes.replace("## Post-release update (2026-11-24)", "## Post-release update")),
                ("no statement that the update applies", self.notes.replace(statement, "This section was added later.")),
                ("no result", self.notes.replace(self.result, "**Acceptance result.** The acceptance of 1.0.13 is recorded "
                                                               "in the acceptance reports.")),
                ("result of another version", self.notes.replace(self.result, self.result.replace("1.0.13", "1.0.12"))),
                ("only a reference to this release", self.notes.replace(
                    self.result, "**Acceptance result.** NetOps 1.0.12 passed. See NetOps 1.0.13.")),
                ("other label", self.notes.replace("**Acceptance result.**", "**Installation result.**"))):
            with self.subTest(label=label):
                self.assertEqual(gate.release_state_errors(self.NOTES, notes, self.V), self.findings(self.TAGGED))

    def test_a_later_update_does_not_exempt_text_in_an_earlier_update(self):
        older_update = ("## Post-release update (2026-11-23)\n\n"
                        "### Acceptance\n\nThe results of NetOps 1.0.13 will be published.\n\n")
        notes = self.notes[:self.update] + older_update + self.notes[self.update:]
        self.assertEqual(gate.release_state_errors(self.NOTES, notes, self.V),
                         self.findings((("will be published", 26),)))

    def test_only_the_nearest_tagged_section_matching_the_label_is_exempt(self):
        notes = "## Acceptance\n\nThe acceptance is pending.\n\n" + self.notes
        self.assertEqual(gate.release_state_errors(self.NOTES, notes, self.V), self.findings((("pending", 3),)))

    def test_the_update_itself_and_the_other_sections_are_checked(self):
        # a promise in the update: it is reported, and the update no longer replaces the tagged section
        notes = self.notes.replace(self.result, self.result + " The installation results will be added later.")
        self.assertEqual(gate.release_state_errors(self.NOTES, notes, self.V),
                         self.findings(self.TAGGED + (("will be published", 26), ("results will be", 26))))
        # a section that the update does not replace stays current
        line = next(line for line in self.notes.splitlines() if line.startswith("- To upgrade, back up"))
        notes = self.notes.replace(line, line + " Until then, keep 1.0.12.")
        self.assertEqual(gate.release_state_errors(self.NOTES, notes, self.V), self.findings((("until then", 14),)))

    def test_the_readme_of_the_update_passes(self):
        self.assertEqual(gate.release_state_errors("README.md", self.readme, self.V), [])
        clients = gate.section(self.readme, "#### Tested MCP clients")
        self.assertEqual(gate.tested_client_results(clients, self.V), ["PASS 99/99", "PASS 99/99"])
        self.assertEqual(gate.client_acceptance_errors(clients, self.V), [])
        self.assertEqual(gate.support_errors(self.readme, "Live verification of NetOps %s." % self.V, self.V), [])

    def test_the_client_table_may_follow_a_paragraph_of_its_subsection(self):
        # the dated introduction, then a paragraph with the link to the signed reports, then the table
        intro = next(line for line in self.readme.splitlines() if line.startswith("**Tested for NetOps 1.0.13 (2026-11-24)**"))
        head, separator, reports = intro.partition(" The client reports are")
        self.assertTrue(separator)
        readme = self.readme.replace(intro, head + "\n\nThe client reports are" + reports)
        clients = gate.section(readme, "#### Tested MCP clients")
        self.assertEqual(gate.tested_client_results(clients, self.V), ["PASS 99/99", "PASS 99/99"])
        self.assertEqual(gate.support_errors(readme, "Live verification of NetOps %s." % self.V, self.V), [])
        # the Result column is still required
        changed = clients.replace("| Client | Version | Platform | Result |", "| Client | Version | Platform | Outcome |")
        self.assertEqual(gate.tested_client_results(changed, self.V), [])
        self.assertEqual(gate.client_acceptance_errors(changed, self.V),
                         ["README Tested MCP clients for 1.0.13 has no client result"])

    def test_a_table_of_another_subsection_does_not_count(self):
        v, table = self.V, "| Client | Result |\n|---|---|\n| Codex CLI | PASS |\n"
        for label, clients in (
                ("next version label", "**Tested for NetOps %s (2026-11-24)** on the image.\n\nSee the reports.\n\n"
                                       "**Tested for NetOps 1.0.12 (2026-11-01)**\n\n" % v + table),
                ("bold version line", "**Tested for NetOps %s (2026-11-24)** on the image.\n\n**NetOps 1.0.12:** passed.\n\n" % v
                                      + table),
                ("heading", "**Tested for NetOps %s (2026-11-24)** on the image.\n\n#### Earlier clients\n\n" % v + table),
                ("no table", "**Tested for NetOps %s (2026-11-24)** on the image.\n\nSee the reports.\n" % v)):
            with self.subTest(label=label):
                self.assertEqual(gate.tested_client_results(clients, v), [])
                self.assertEqual(gate.client_acceptance_errors(clients, v),
                                 ["README Tested MCP clients for %s has no client result" % v])

    def test_an_indented_heading_ends_the_client_results_subsection(self):
        clients = gate.section(self.readme, "#### Tested MCP clients")
        table = clients.index("| Client | Version | Platform | Result |")
        for indent in range(4):
            with self.subTest(indent=indent):
                changed = clients[:table] + " " * indent + "##### Results for NetOps 1.0.12\n\n" + clients[table:]
                self.assertEqual(gate.client_acceptance_errors(changed, self.V),
                                 ["README Tested MCP clients for 1.0.13 has no client result"])

class CandidateBranchTriggers(unittest.TestCase):
    def setUp(self):
        import tomllib
        self.version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        self.texts = {name: (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
                      for name in ("ci.yml", "candidate.yml", "codeql.yml")}
        branch = "release/" + self.version + "-candidate"
        self.baseline = {name: gate.CANDIDATE_BRANCH.sub(branch, text) for name, text in self.texts.items()}
    def test_current_workflow_triggers(self):
        self.assertEqual(gate.workflow_branch_errors(self.texts, self.version), [])
    def test_wildcard_or_stale_candidate_branch_is_refused(self):
        branch = "release/" + self.version + "-candidate"
        self.assertEqual(gate.workflow_branch_errors(self.baseline, self.version), [])
        for name in ("candidate.yml", "codeql.yml"):
            for replacement in ("release/*-candidate", "release/0.9.9-candidate", "main"):
                with self.subTest(name=name, replacement=replacement):
                    texts = dict(self.baseline, **{name: self.baseline[name].replace(branch, replacement)})
                    errors = gate.workflow_branch_errors(texts, self.version)
                    self.assertTrue(any(error.startswith(name + " ") for error in errors))
    def test_ci_must_include_every_branch(self):
        branches = '    branches:\n      - "**"\n'
        for replacement in ('    branches-ignore:\n      - "release/*-candidate"\n',
                            branches + '\n      - "!release/*-candidate"\n',
                            '    branches:\n      - "main"\n', ""):
            with self.subTest(replacement=replacement):
                self.assertIn(branches, self.texts["ci.yml"])
                texts = dict(self.baseline, **{"ci.yml": self.baseline["ci.yml"].replace(branches, replacement)})
                self.assertEqual(gate.workflow_branch_errors(texts, self.version),
                                 ["ci.yml must run on pushes to all branches and tags"])

if __name__ == "__main__":
    unittest.main()
