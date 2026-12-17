"""Kontrola záznamníku parity 1.0.23 (spouští se v kontejneru engine obrazu, ne v sadě `release`).

    python -B -m unittest -v check_parity_record     # z adresáře release/tests/support, PYTHONPATH jako v README záznamů

Soubor se jmenuje `check_*`, aby ho sběr testů sad nenašel (záznamník potřebuje balíčky produktu).
"""
import csv
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import parity_record as pr  # noqa: E402

ROOT = Path(os.environ.get("PARITY_ROOT", Path(__file__).resolve().parents[3]))
ULOZENO = ROOT / pr.FIXTURES / "zaznamy"
SOUBORY = ("vstupy.json", "zaznamy.json", "hranice.json", "SOUHRN.md")


def _nacti(name):
    return json.loads((ULOZENO / name).read_text())


class ZaznamnikTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.runs = []
        for n in (1, 2):
            out = Path(cls.tmp.name) / f"beh{n}"
            rc = pr.hlavni(["--root", str(ROOT), "--out", str(out)])
            assert rc == 0, rc
            cls.runs.append(out)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_two_runs_are_byte_identical_and_equal_to_stored_records(self):
        for name in SOUBORY:
            first, second = [(run / name).read_bytes() for run in self.runs]
            self.assertEqual(first, second, f"dva běhy se liší: {name}")
            self.assertEqual(first, (ULOZENO / name).read_bytes(), f"uložený záznam se liší od nového běhu: {name}")

    def test_files_are_canonical_json(self):
        for name in ("vstupy.json", "zaznamy.json", "hranice.json"):
            text = (ULOZENO / name).read_text()
            self.assertEqual(text, pr.kanon(json.loads(text)), f"{name} není kanonický (seřazené klíče, odsazení)")

    def test_inventory_covers_every_out_file_once_with_the_pinned_hash(self):
        with (ROOT / pr.SOUPIS).open(newline="") as handle:
            soupis = list(csv.DictReader(handle, delimiter="\t"))
        vstupy = _nacti("vstupy.json")["vstupy"]
        self.assertEqual(len(soupis), 2205)
        self.assertEqual([(v["path"], v["sha256"]) for v in vstupy], sorted((r["path"], r["sha256"]) for r in soupis))
        with (ROOT / pr.POCTY).open(newline="") as handle:
            pocty = {r["suite"].lower(): int(r["out"]) for r in csv.DictReader(handle, delimiter="\t")}
        for component in ("core", "helper", "auditor", "admin"):
            self.assertEqual(sum(1 for v in vstupy if v["component"] == component), pocty[component])

    def test_every_input_is_replayable_with_a_full_binding_or_has_a_concrete_reason(self):
        vstupy = _nacti("vstupy.json")["vstupy"]
        zaznamy = {z["id"] for z in _nacti("zaznamy.json")["zaznamy"]}
        for v in vstupy:
            if v["replayable"]:
                self.assertIn(v["path"], zaznamy)
                b = v["binding"]
                for key in ("command", "parameters", "platform", "query", "rc", "tables", "source"):
                    self.assertIn(key, b, v["path"])
                self.assertIsInstance(b["rc"], int)
                self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", v["output_sha256"]))
            else:
                self.assertIn(v["reason_code"], pr.DUVODY, v["path"])
                self.assertTrue(v["reason"] and "detail" in v, v["path"])
        self.assertEqual(len(zaznamy), sum(1 for v in vstupy if v["replayable"]))

    def test_each_platform_has_every_boundary_variant_and_the_secret_is_masked(self):
        platforms = {z["binding"]["platform"] for z in _nacti("zaznamy.json")["zaznamy"]}
        cases = _nacti("hranice.json")["pripady"]
        for platform in platforms:
            variants = {c["input"]["transformation"] for c in cases if c["id"].startswith(platform + "/")}
            self.assertGreaterEqual(variants, {"zkraceny", "prazdny", "vadny", "zamitnuty_zarizenim", "tajemstvi"}, platform)
        for case in cases:
            if case["input"]["transformation"] == "tajemstvi":
                self.assertTrue(case["masking"]["changed"], case["id"])
                self.assertFalse(case["masking"]["secret_in_masked"], case["id"])
            if case["input"]["transformation"] == "prazdny":
                self.assertEqual(case["status"], "empty", case["id"])
            if case["input"]["transformation"] == "zamitnuty_zarizenim":
                self.assertTrue(case["refusal"]["refused"] or case["status"] != "ok", case["id"])

    def test_records_hold_no_known_synthetic_secret(self):
        for run in (*self.runs, ULOZENO):
            for path in sorted(run.iterdir()):
                text = path.read_text()
                self.assertIsNone(pr.TAJEMSTVI.search(text), path)
                self.assertNotRegex(text, r'"secret_in_(?:masked|text)": true')
                self.assertNotIn("wire-test-password", text, path)

    def test_secret_detector_flags_a_planted_secret_and_a_leak_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.json").write_text('{"x": "CANARY-9f3k2-value-token"}')
            self.assertEqual(len(pr.over_tajemstvi(Path(tmp))), 1)
            Path(tmp, "a.json").write_text('{"secret_in_masked": true}')
            self.assertEqual(len(pr.over_tajemstvi(Path(tmp))), 1)
            Path(tmp, "a.json").write_text('{"secret_in_masked": false}')
            self.assertEqual(pr.over_tajemstvi(Path(tmp)), [])

    def test_normalization_list_is_exactly_what_is_needed(self):
        def walk(value, found):
            if isinstance(value, dict):
                for key, item in value.items():
                    if item == pr.NORMALIZOVANO:
                        found.add(key)
                    walk(item, found)
            elif isinstance(value, list):
                for item in value:
                    walk(item, found)
            return found

        self.assertEqual(pr.NORMALIZOVANA_POLE, ("captured_at", "operation_id"))
        self.assertEqual(pr.normalizuj({"a": {"captured_at": "x", "k": [{"operation_id": "y"}]}}),
                         {"a": {"captured_at": pr.NORMALIZOVANO, "k": [{"operation_id": pr.NORMALIZOVANO}]}})
        self.assertEqual(walk(pr.normalizuj({"a": {"captured_at": "x", "k": [{"operation_id": "y"}]}}), set()),
                         set(pr.NORMALIZOVANA_POLE))
        self.assertTrue(pr.TAJEMSTVI.search("synthetic-canary"))

    def test_normalization_is_needed_for_a_real_parse(self):
        # RED bez normalizace: dvě obálky téhož parseru se liší časem; po normalizaci jsou shodné.
        import time
        from netops_helper import tables as t
        text = "Port  Name  Status  Vlan  Duplex  Speed  Type\nEt1  x  connected  1  full  1G  1000BASE-T\n"
        first = t.parse("arista_eos", "interface", "interfaces", text, rc=0, command="show interfaces status")
        time.sleep(0.01)
        second = t.parse("arista_eos", "interface", "interfaces", text, rc=0, command="show interfaces status")
        self.assertNotEqual(pr.sha_obj(first), pr.sha_obj(second))
        self.assertEqual(pr.sha_obj(pr.normalizuj(first)), pr.sha_obj(pr.normalizuj(second)))


if __name__ == "__main__":
    unittest.main()
