"""Regression cases for fixture platforms and token boundaries in the redaction floor report."""
from __future__ import annotations

import ast
import importlib.util
from pathlib import Path
import re
import unittest


_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "redaction_floor_diff.py"
_SPEC = importlib.util.spec_from_file_location("redaction_floor_diff", _SCRIPT)
floor_diff = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(floor_diff)


_PLATFORM_CASES = [
    ("real/forti_adc/status.out", "fortiadc"),
    ("real/forti-adc/status.out", "fortiadc"),
    ("real/forti_adc/fortios_status.out", "fortiadc"),
    ("real/fabric_engine/ports.out", "fabric_engine"),
    ("real/fabric-engine/ports.out", "fabric_engine"),
    ("real/security_fabric/summary.out", "fortios"),
    ("real/c9800_wireless_controller/wlans.out", "ios"),
    ("real/notjunos/junosity.out", "other"),
]


_TOKEN_CASES = [
    ("entry ", "before.after", " end"),
    (r'log\npassword=\"', "FixtureValue", r'\"\tend'),
    ("log\x1b[31m", "FixtureValue", "\x1b[0m end"),
    (r"log\u001b[31m", "FixtureValue", r"\u001b[0m end"),
    ("entry ", r"before\\nafter", " end"),
]


# One fixture path per platform whose read runs a platform redaction step (stem names the read).
_LAYER_CASES = [
    ("exos", "x/exos/radius.out"), ("exos", "x/exos/log_messages.out"),
    ("ios", "x/ios/users.out"), ("ios", "x/ios/log_messages.out"), ("ios", "x/ios/hsrp_detail.out"),
    ("nxos", "x/nxos/users.out"), ("nxos", "x/nxos/log_messages.out"), ("nxos", "x/nxos/hsrp_detail.out"),
    ("eos", "x/eos/radius_status.out"),
    ("fabric_engine", "x/voss/{voss_query}.out"),
    ("fortios", "x/fortios/ike_gateway.out"),
    ("fortiadc", "x/fortiadc/monitor.out"),
    ("ruckus", "x/ruckus/config.out"),
]
_SAMPLE = "01/02/2026 10:11:12.13 <Info:AAA.logout> user logged out\nline two\n"


class RedactionFloorDiff(unittest.TestCase):
    def test_platform_names_are_complete_path_tokens(self):
        for relative, platform in _PLATFORM_CASES:
            with self.subTest(relative=relative):
                self.assertEqual(floor_diff.platform_of(relative), platform)

    def test_record_recovers_exact_token_bounds(self):
        for prefix, token, suffix in _TOKEN_CASES:
            with self.subTest(prefix=prefix, token=token):
                text = prefix + token + suffix
                start = len(prefix) + 2
                end = len(prefix) + len(token) - 2
                record = floor_diff._record(text, ((), ()), start, end, "response", "current",
                                            token_edges=floor_diff._token_edges(text))
                self.assertEqual(record[:3], [1, len(prefix), len(token)])

    def test_every_platform_layer_is_a_current_callable_returning_text(self):
        for platform, relative in _LAYER_CASES:
            with self.subTest(platform=platform, relative=relative):
                if "{voss_query}" in relative:
                    from netops_helper import plugin_host
                    queries = plugin_host.xt_layer("read.query_catalog.catalog_fabric_engine").QUERIES
                    relative = relative.format(voss_query=sorted(queries)[0])
                stem = Path(relative).stem.lower()
                layers = floor_diff._platform_layers(platform, stem, relative, _SAMPLE)
                self.assertTrue(layers, f"no platform layer for {relative}")
                for layer, function in layers:
                    self.assertTrue(callable(function), layer)
                    self.assertIn(layer, floor_diff.LAYER_PACKAGES)
                    try:
                        result = function(_SAMPLE)
                    except AttributeError as error:
                        self.fail(f"layer {layer} calls a missing function: {error}")
                    except Exception:
                        continue  # The report records a mismatched read shape as a layer error.
                    self.assertIsInstance(result, str, layer)

    def test_log_layers_do_not_reference_removed_functions(self):
        from netops_helper import sanitize

        source = _SCRIPT.read_text(encoding="utf-8")
        for name in sorted(set(re.findall(r"sanitize\.(\w+)", source))):
            self.assertTrue(hasattr(sanitize, name), f"generator uses missing sanitize.{name}")

    def test_parser_attributes_exist(self):
        def parser_name(node):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_parser":
                return ast.literal_eval(node.args[0])

        tree = ast.parse(_SCRIPT.read_text(encoding="utf-8"))
        aliases = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and (name := parser_name(node.value)):
                for target in node.targets:
                    aliases[target.id] = name

        references = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                owner = node.value
                name = aliases.get(owner.id) if isinstance(owner, ast.Name) else parser_name(owner)
                if name:
                    references.add((name, node.attr))
        self.assertTrue(references)
        for name, attr in sorted(references):
            with self.subTest(parser=name, attribute=attr):
                self.assertTrue(hasattr(floor_diff._parser(name), attr), f"generator uses missing {name}.{attr}")

    def test_fortiadc_monitor_masks_both_settings_and_inline_values(self):
        # Derived from the FortiADC NTP monitoring fixture with synthetic credential fields.
        relative = "components/netops-helper/tests/fixtures/fortiadc_adc_monitoring/ntp.out"
        capture = (floor_diff.ROOT / relative).read_text(encoding="utf-8")
        sample = capture + 'set password "example value"\r\nNTP authentication key: "example value" stratum: 2\n'
        [(layer, redact)] = floor_diff._platform_layers("fortiadc", "ntp", relative, sample)
        self.assertEqual(layer, "adc_monitoring.safe_text")
        self.assertEqual(redact(sample), capture + 'set password "<REDACTED>"\n'
                                                 'NTP authentication key: "<REDACTED>" stratum: 2\n')

    def test_plugin_parser_supplies_the_firmware_of_a_headerless_capture(self):
        import shutil
        import subprocess
        import sys
        import tempfile

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            core = Path("components/netops-core/src/netops_core")
            shutil.copytree(floor_diff.ROOT / core, root / core, ignore=shutil.ignore_patterns("plugins"))
            (root / "src/netops").mkdir(parents=True)
            shutil.copy(floor_diff.ROOT / "src/netops/__init__.py", root / "src/netops")
            parser = root / core / "plugins/example/disclosure/config_fortiadc.py"
            parser.parent.mkdir(parents=True)
            parser.write_text("SUPPORTED = ('FortiADC-VM', '7.6.7', '0001')\n", encoding="utf-8")
            (root / "scripts").mkdir()
            shutil.copy(_SCRIPT, root / "scripts")
            code = ("import sys; sys.path.insert(0, 'scripts'); import redaction_floor_diff as diff; "
                    "assert diff._forti_firmware('fortiadc', '') == ('FortiADC-VM', '7.6.7', '0001')")
            subprocess.run([sys.executable, "-B", "-c", code], cwd=root, check=True)

    def test_unexplained_change_of_a_stored_v1_line_fails_the_check(self):
        import contextlib
        import io
        import tempfile
        from argparse import Namespace

        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / floor_diff._DISCLOSURE / "cisco_ios/example.v1017.txt"
            path.parent.mkdir(parents=True)
            path.write_text("unrecognized statement\n", encoding="utf-8")
            original = floor_diff.ROOT
            try:
                floor_diff.ROOT = Path(raw)
                args = Namespace(component=["core"], platform=None, jobs=1, report=None)
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    status = floor_diff.strict_check(args)
                self.assertIn("V1-CHANGED", output.getvalue())
                self.assertEqual(status, 1)
            finally:
                floor_diff.ROOT = original

    def test_fortiadc_configuration_captures_reach_the_standard_read(self):
        # The plugin's policy_for takes the host configuration service. Called without it, every FortiADC
        # configuration capture raised TypeError, which the check counted as a refusal of the standard read: the
        # strict subset of the FortiADC configuration lost its coverage without a failure.
        jobs = [job for job in floor_diff.strict_jobs(platforms=["fortiadc"])
                if floor_diff.strict_platform_of(job[0]) == "fortiadc"]
        results = floor_diff.strict_run(jobs)
        self.assertEqual([(item["label"], item["error"]) for item in results if "error" in item], [])
        captures = [item for item in results if item.get("source") == "capture"]
        self.assertEqual([item["label"] for item in captures if item.get("standard_refused") == "TypeError"], [])
        read = [item for item in captures if item.get("standard_refused") is None]
        self.assertTrue(read, "no FortiADC configuration capture reaches the strict projection")
        self.assertTrue(all(item["kind"] == "config" and item["lines"] for item in read))

    def test_stored_fortinet_records_use_the_plugin_policy_of_the_host_configuration(self):
        from netops_helper import configuration

        for platform, firmware in (("fortios", ("FortiGate-60F", "7.6.8", "3744")), ("fortiadc", None)):
            with self.subTest(platform=platform):
                module = floor_diff._parser("config_" + platform)
                firmware = firmware or module.SUPPORTED
                policy = module.policy_for(firmware, configuration=configuration)
                record = {"text": "config system global\nend\n", "firmware": list(firmware), "origin": "read",
                          "profile": policy.identifier, "redaction_version": 1}
                [case] = floor_diff._record_cases("x/%s/record.json" % platform, platform, record)
                self.assertIn(case["source"], ("record-1.0.19", "record"))
                # The record of another policy is refused by its identifier, so the policy itself was built.
                [case] = floor_diff._record_cases("x/%s/record.json" % platform, platform,
                                                  dict(record, profile="another-policy"))
                self.assertEqual((case["source"], case["standard_refused"]), ("record", "record-ValueError"))

    def test_a_fault_of_the_standard_read_is_an_error_not_a_refusal(self):
        relative = "components/netops-auditor/tests/fixtures/rules/fortiadc.mgmt.trusted-hosts-open/negative.conf"
        original = floor_diff.config_kind

        def standard_read(error):
            def standard(value):
                raise error
            return lambda platform, label, text: ("config", standard)

        try:
            floor_diff.config_kind = standard_read(TypeError("synthetic fault"))
            results = floor_diff.strict_file((relative, "auditor"))
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0]["error"].startswith("TypeError: synthetic fault"), results[0])
            self.assertNotIn("standard_refused", results[0])
            floor_diff.config_kind = standard_read(ValueError("synthetic refusal"))
            results = floor_diff.strict_file((relative, "auditor"))
            self.assertEqual(results[0]["standard_refused"], "ValueError")
            self.assertNotIn("error", results[0])
        finally:
            floor_diff.config_kind = original
