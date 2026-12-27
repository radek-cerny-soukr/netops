"""Public release declarations and the API comparison boundary."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

RELEASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RELEASE))
import api_compare
import api_changes

PAIR = {"from": "1.0.24", "to": "1.0.25"}
API = dict(tool="status", kind="added", reason="Expose status")
CHANGE = dict(operation="status", aspect="state", before="unknown", after="down",
              reason="Report the explicit link state")


class Changes(unittest.TestCase):
    def test_registration_roles(self):
        self.assertEqual(api_changes.ROLES, {role for role, _ in api_compare.REGISTRATION_SOURCES})

    def test_comparison_rejects_unknown_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "changes.json"
            path.write_text(json.dumps(dict(PAIR, changes=[dict(API, typo=True)])))
            with self.assertRaises(ValueError):
                api_compare.declaration(None, str(path), *PAIR.values())

    def test_all_release_files(self):
        for patch in range(4, 25):
            path = RELEASE.parent / api_changes.declaration_path(f"1.0.{patch}", f"1.0.{patch + 1}")
            with self.subTest(path=path):
                doc = api_changes.read(None, path)
                self.assertEqual(path.name, Path(api_changes.declaration_path(doc["from"], doc["to"])).name)
        self.assertTrue((RELEASE.parent / api_changes.declaration_path(*PAIR.values())).is_file())

    def test_separate_consumers(self):
        behavior = [dict(CHANGE, aspect=a) for a in sorted(api_changes.ASPECTS)]
        behavior.append(dict(CHANGE, families=["exos", "fabric_engine"], point="link-state"))
        doc = dict(PAIR, changes=[dict(API, operation="status", aspect="parser")], behavior=behavior)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "changes.json"
            path.write_text(json.dumps(doc))
            self.assertEqual(api_changes.read(None, path), doc)
            for source in (False, True):
                _, entries = api_compare.declaration(None, str(path), *PAIR.values(), source=source)
                self.assertEqual(entries, {("status", "added"): doc["changes"]})
                rows = api_compare.check_declaration([dict(object="status", kind="definition")], entries, str(path))
                self.assertEqual(rows[0][0], "FAIL")

    def test_disjoint_pointers_and_os_scopes(self):
        pointer = dict(API, kind="response", removed_keys=["/x"])
        doc = dict(PAIR, changes=[pointer, dict(pointer, removed_keys=["/y"])],
                   behavior=[dict(CHANGE, families=[os_id], before=False, after=0) for os_id in ("linux", "exos")])
        self.assertEqual(api_changes.parse(json.dumps(doc)), doc)
        doc["changes"][1]["removed_keys"].append("/x")
        with self.assertRaises(ValueError):
            api_changes.parse(json.dumps(doc))

    def test_invalid_records(self):
        base = dict(PAIR, changes=[])
        pointer = dict(API, kind="definition", removed_keys=["/x"])
        for section, record in (("behavior", CHANGE), ("changes", API)):
            for field in record:
                with self.subTest(section=section, missing=field), self.assertRaises(ValueError):
                    api_changes.parse(json.dumps({**base, section: [{k: v for k, v in record.items() if k != field}]}))
            for bad in (None, dict(record, extra=True), dict(record, reason=" "), dict(record, aspect="other"),
                        dict(record, point="internal/123"), dict(record, operation="*"), dict(record, families=[]),
                        dict(record, families=["voss"]), dict(record, families=["exos", "exos"])):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    api_changes.parse(json.dumps({**base, section: [bad]}))
        for bad in (dict(API, kind="other"), dict(API, breaking=1), dict(API, kind="response"),
                    dict(API, added_keys={}), dict(pointer, removed_keys={}), dict(pointer, removed_keys=["x"]),
                    dict(pointer, removed_keys=["/x", "/x"]), dict(pointer, added_keys={"/z": {"bad": 1}})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                api_changes.parse(json.dumps(dict(base, changes=[bad])))
        for bad in (dict(CHANGE, after="*"), dict(CHANGE, before="down")):
            with self.assertRaises(ValueError):
                api_changes.parse(json.dumps(dict(base, behavior=[bad])))

    def test_a_fingerprint_record_holds_only_sha256_of_the_same_profiles(self):
        path = RELEASE / "acceptance/api-changes-1.0.27-1.0.28.json"
        name = "fabric-engine-smlt.json"

        def edited(change):
            doc = json.loads(path.read_text(encoding="utf-8"))
            record, = (item for item in doc["behavior"] if item.get("point") == "fingerprint")
            change(record)
            return json.dumps(doc)

        self.assertEqual(api_changes.parse(edited(lambda record: None)), api_changes.read(None, path))
        for side in ("before", "after"):
            for bad in ({}, None, [], "", "0", "A" * 64, "0" * 63, "0" * 64 + "\n", 0, True):
                with self.subTest(side=side, bad=bad), self.assertRaisesRegex(ValueError, "SHA-256 maps"):
                    api_changes.parse(edited(lambda record: record[side].update({name: bad})))
            with self.subTest(side=side, bad="absent"), self.assertRaisesRegex(ValueError, "SHA-256 maps"):
                api_changes.parse(edited(lambda record: record[side].pop(name)))

    def test_invalid_documents_and_duplicates(self):
        base = dict(PAIR, changes=[])
        invalid = [[], PAIR, {"changes": []}, dict(base, typo=[]), dict(base, to="x"), dict(base, changes={}),
                   dict(base, behavior={}), dict(base, source_registrations={"bad": "x"}),
                   dict(base, source_registrations={"gateway": ""}), dict(base, inputs={}),
                   dict(base, connection=[{}]), dict(base, successful_responses={}), dict(base, admin_profiles=[]),
                   dict(base, changes=[API, dict(API, reason="Another reason")]),
                   dict(base, behavior=[dict(CHANGE, families=["exos", "linux"]), dict(CHANGE, families=["exos"])])]
        for doc in invalid:
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                api_changes.parse(json.dumps(doc))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            api_changes.parse('{"changes":[],"changes":[]}')


if __name__ == "__main__":
    unittest.main()
