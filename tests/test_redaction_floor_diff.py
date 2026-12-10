"""Regression cases for fixture platforms and token boundaries in the redaction floor report."""
from __future__ import annotations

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
    ("real/fabric_engine/ports.out", "voss"),
    ("real/fabric-engine/ports.out", "voss"),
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
    ("voss", "x/voss/{voss_query}.out"),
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
                    from netops_helper.query_catalog.fabric_engine import QUERIES
                    relative = relative.format(voss_query=sorted(QUERIES)[0])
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
