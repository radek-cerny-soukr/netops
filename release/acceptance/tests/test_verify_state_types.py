"""Typed comparisons of real verify_state reports, run in parallel with the other capture tests."""
import copy
import json
import unittest

from mcp_support import BASE_TOOLS, CATALOG, mcp
from test_verify_state_capture_contract import Reports, base, generator


def result_of(capture, name):
    return capture["calls"][name]["reply"]["result"]


class TypedComparison(Reports):
    """E4: JSON types, absence and null, the approved masks."""

    def status(self, **values):
        return mcp(status=values)

    def test_true_is_not_one_and_false_is_not_zero_at_any_depth(self):
        for label, old, new in (("true/1", {"flag": True}, {"flag": 1}), ("false/0", {"flag": False}, {"flag": 0}),
                                ("list true/1", {"flags": [True, 2]}, {"flags": [1, 2]}),
                                ("list false/0", {"flags": [0]}, {"flags": [False]}),
                                ("nested", {"a": {"b": [{"c": False}]}}, {"a": {"b": [{"c": 0}]}})):
            with self.subTest(case=label):
                resp, detail = self.response_result(self.status(**old), self.status(**new))
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn("helper_status response changed_keys", detail)

    def test_equal_json_values_with_different_float_spelling_still_match(self):
        resp, detail = self.response_result(self.status(count=1, items=[1, 2.5]), self.status(count=1.0, items=[1.0, 2.5]))
        self.assertEqual(resp, "OK", detail)

    def test_absence_null_and_empty_are_three_states(self):
        for label, old, new in (("absent/null", {}, {"a": None}), ("null/absent", {"a": None}, {}),
                                ("null/false", {"a": None}, {"a": False}), ("null/empty", {"a": None}, {"a": {}}),
                                ("empty list/empty object", {"a": []}, {"a": {}})):
            with self.subTest(case=label):
                resp, detail = self.response_result(self.status(**old), self.status(**new))
                self.assertEqual(resp, "FAIL", detail)

    def test_a_null_structured_content_is_not_an_absent_one(self):
        old, new = mcp(), mcp()
        text = [{"type": "text", "text": "null"}]
        old["calls"]["helper_status"]["reply"]["result"] = {"structuredContent": None, "content": text, "isError": False}
        new["calls"]["helper_status"]["reply"]["result"] = {"content": text, "isError": False}
        resp, detail = self.response_result(old, new)
        self.assertEqual(resp, "FAIL", detail)
        self.assertIn("helper_status response", detail)

    def test_only_the_approved_paths_are_masked(self):
        resp, detail = self.response_result(self.status(uptime=5, time="a", version="1.0.5", checked_at=1),
                                            self.status(uptime=9, time="b", version="1.0.6", checked_at=2))
        self.assertEqual(resp, "OK", detail)
        for label, old, new, text in (
                ("nested uptime", {"inner": {"uptime": 5}}, {"inner": {"uptime": 9}}, "/inner/uptime"),
                ("nested time in a list", {"rows": [{"time": "a"}]}, {"rows": [{"time": "b"}]}, "/rows"),
                ("uptime of the wrong shape", {"uptime": "5 days"}, {"uptime": "9 days"}, "/uptime"),
                ("time as a flag", {"time": True}, {"time": False}, "/time"),
                ("version nested", {"inner": {"version": "1.0.5"}}, {"inner": {"version": "1.0.6"}}, "/inner/version"),
                ("version of the wrong shape", {"version": ["1.0.5"]}, {"version": ["1.0.6"]}, "/version")):
            with self.subTest(case=label):
                resp, detail = self.response_result(self.status(**old), self.status(**new))
                self.assertEqual(resp, "FAIL", detail)
                self.assertIn(text, detail)

    def test_the_age_of_an_audit_row_is_masked_only_at_its_path_and_shape(self):
        old, new = mcp(), mcp()
        row = result_of(new, "audit_status")["structuredContent"]["devices"][0]
        row["age_hours"] = 300.5
        self.assertEqual(self.response_result(old, new)[0], "OK")
        row["age_hours"] = "300.5"
        resp, detail = self.response_result(old, new)
        self.assertEqual(resp, "FAIL", detail)
        row["age_hours"] = 1.0
        result_of(old, "audit_status")["structuredContent"]["devices"][0]["inner"] = {"age_hours": 4}
        row["inner"] = {"age_hours": 5}
        resp, detail = self.response_result(old, new)
        self.assertEqual(resp, "FAIL", detail)

    def test_the_catalogue_and_declared_values_keep_the_json_types(self):
        old, new = copy.deepcopy(CATALOG), copy.deepcopy(CATALOG)
        old["linux"]["kernel"], new["linux"]["kernel"] = [True, [0]], [1, [False]]
        resp, detail = self.response_result(mcp(catalog=old), mcp(catalog=new))
        self.assertEqual(resp, "FAIL", detail)
        self.assertIn("/queries/linux/kernel", detail)
        change = [{"tool": "helper_status", "kind": "response", "added_keys": base.keys(flag=True), "reason": "105-X03 abc"}]
        self.assertEqual(self.response_result(mcp(), self.status(flag=True), change)[0], "OK")
        for wrong in (1, "true", [True]):
            with self.subTest(actual=wrong):
                resp, detail = self.response_result(mcp(), self.status(flag=wrong), change)
                self.assertEqual(resp, "FAIL", detail)

    def test_the_generator_records_a_change_of_type(self):
        before, after = mcp(status={"flag": True, "rows": [False]}), mcp(status={"flag": 1, "rows": [0]})
        declaration = generator.generate(before, after, "1.0.5", "1.0.6", {"helper_status response": "Counts replace flags."})
        item, = declaration["changes"]
        self.assertEqual(sorted(item["changed_keys"]), ["/flag", "/rows"])
        self.assertEqual(item["changed_keys"]["/flag"]["value"], 1)
        self.assertEqual(generator.generate(before, copy.deepcopy(before), "1.0.5", "1.0.6")["changes"], [])


class IsErrorTypes(Reports):
    """E4: isError keeps its JSON type and rollback-FROM compares the definitions by type."""

    def with_is_error(self, name, value):
        capture = mcp()
        capture["calls"][name]["reply"]["result"]["isError"] = value
        return capture

    def test_is_error_one_is_not_true_and_zero_is_not_false(self):
        for name in ("helper_status", "target_scope", "audit_status", "admin_status", "read_query_catalog"):
            for old, new in ((False, 0), (0, False), (0, 0)):
                with self.subTest(tool=name, case="%r -> %r" % (old, new)):
                    resp, detail = self.response_result(self.with_is_error(name, old), self.with_is_error(name, new))
                    self.assertEqual(resp, "FAIL", detail)
        for name in ("helper_status", "target_scope"):
            with self.subTest(tool=name, case="false -> false"):
                self.assertEqual(self.response_result(self.with_is_error(name, False), self.with_is_error(name, False))[0], "OK")

    def test_the_refusal_needs_the_boolean_true_on_both_sides(self):
        def refusal(value):
            capture = mcp()
            capture["calls"]["ssh_read_not_enrolled"]["reply"]["result"]["isError"] = value
            return capture
        self.assertEqual(self.response_result(refusal(True), refusal(True))[0], "OK")
        for old, new in ((True, 1), (1, True), (1, 1)):
            with self.subTest(case="%r -> %r" % (old, new)):
                resp, detail = self.response_result(refusal(old), refusal(new))
                self.assertEqual(resp, "FAIL", detail)

    def test_the_generator_does_not_equate_is_error_values(self):
        for old, new in ((False, 0), (0, False)):
            with self.subTest(case="%r -> %r" % (old, new)), self.assertRaisesRegex(ValueError, "changed result state"):
                generator.generate(self.with_is_error("helper_status", old), self.with_is_error("helper_status", new), "1.0.5", "1.0.6", draft=True)

    def test_rollback_from_compares_the_definitions_by_type(self):
        """The reproduction of the review: true in an argument schema of the rollback capture becomes 1."""
        def with_flag(value):
            tools = copy.deepcopy(BASE_TOOLS)
            tools[0]["inputSchema"]["additionalProperties"] = value
            return mcp(tools)
        same = self.with_rollback(with_flag(True), with_flag(True), with_flag(True))
        self.assertEqual(same["rollback-FROM"][0], "OK", same["rollback-FROM"][1])
        for label, source, rolled in (("true/1", True, 1), ("false/0", False, 0), ("1/true", 1, True), ("0/false", 0, False)):
            with self.subTest(case=label):
                checks = self.with_rollback(with_flag(source), with_flag(source), with_flag(rolled))
                self.assertEqual(checks["rollback-FROM"][0], "FAIL")
        checks = self.with_rollback(with_flag(True), with_flag(True), mcp())
        self.assertEqual(checks["rollback-FROM"][0], "FAIL")

    def test_the_modes_of_the_upgrade_to_1_0_20_are_compared_by_type(self):
        """P r3 #1: `admin_gate: true` of FROM is not `admin_gate: 1` of TO (the modes are data carried over)."""
        def scope(gate, disclosure="strict"):
            capture = mcp(scope={"target": "linux-a", "security_modes": dict(
                {"admin_gate": gate, "admin_gate_source": "default"}, **({"disclosure": disclosure, "disclosure_source": "default"} if disclosure else {}))})
            return capture
        params = {"FROM_VERSION": "1.0.19", "TO_VERSION": "1.0.20"}
        def disclosure(before, after):
            return self.run_report(before, after, params=params)[0]["disclosure-after-upgrade"]
        def modes(gate, new_gate):
            old = scope(gate, None)
            return disclosure(old, scope(new_gate))
        for gate in (True, False, "enforce"):
            with self.subTest(case="same %r" % (gate,)):
                result, detail = modes(gate, gate)
                self.assertIn("disclosure files preserved=False", detail)  # no manifests in this fixture
                self.assertIn("strict default with unchanged Admin gate in MCP=True", detail)
        for old, new in ((True, 1), (False, 0), (1, True), (0, False)):
            with self.subTest(case="%r -> %r" % (old, new)):
                result, detail = modes(old, new)
                self.assertEqual(result, "FAIL", detail)
                self.assertIn("strict default with unchanged Admin gate in MCP=False", detail)

    def test_the_gateway_configuration_is_compared_by_type(self):
        """P r3 #1: a setting that turns from `true` to `1` (or `false` to `0`) in the restored configuration changed."""
        import io
        import tarfile

        def archive(name, config):
            work = self.root / "work"
            work.mkdir(exist_ok=True)
            data = json.dumps(config).encode()
            with tarfile.open(work / name, "w") as tar:
                member = tarfile.TarInfo("gateway/config.json")
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))

        def configuration(before, after):
            archive("backup.tar", dict(before, product_version="1.0.5"))
            archive("after-gw.tar", dict(after, product_version="1.0.6"))
            return self.run_report(mcp(), mcp())[0]["configuration-unchanged"]

        for value in (True, False, 1, {"nested": [True]}):
            with self.subTest(case="same %r" % (value,)):
                self.assertEqual(configuration({"flag": value}, {"flag": value})[0], "OK")
        for old, new in ((True, 1), (False, 0), (1, True), (0, False), ({"nested": [True]}, {"nested": [1]})):
            with self.subTest(case="%r -> %r" % (old, new)):
                result, detail = configuration({"flag": old}, {"flag": new})
                self.assertEqual(result, "FAIL", detail)
                self.assertIn("flag", detail)
        self.assertEqual(configuration({"flag": 1}, {"flag": 1.0})[0], "OK")
        self.assertEqual(configuration({"flag": None}, {})[0], "FAIL")


if __name__ == "__main__":
    unittest.main()
