"""Fortinet fixture replay: plan of a synthetic tree, the comparison against the declared differences and the
worker over a small synthetic input tree replayed with the product of this tree."""
from collections import Counter
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TOOL = Path(__file__).resolve().parents[1] / "ft_replay.py"
REPO = TOOL.parents[1]
sys.path.insert(0, str(TOOL.parent))
import ft_replay  # noqa: E402

HELPER = "components/netops-helper/tests/fixtures/real/fortinet/fgt_capture"
RULE = "components/netops-auditor/tests/fixtures/rules/fortios.mgmt.example"
DECLARED = {"families": ["fortios"], "operation": "ssh_read", "aspect": "completeness", "point": "extender_list",
            "before": {"status": "ok", "complete": True}, "after": {"status": "incomplete", "complete": False},
            "reason": "An unterminated quoted value makes the listing incomplete."}
ASPECTS = {aspect: {"value": 1} for aspect in ft_replay.ASPECTS}


def write(root, path, text):
    target = Path(root, path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def result(point="extender_list", **changed):
    return {"point": point, "aspects": dict(ASPECTS, **changed)}


class FamilyTest(unittest.TestCase):
    def listing(self, *args, root=REPO):
        return subprocess.check_output([sys.executable, "-B", str(TOOL), "--list", "--root", str(root), *args])

    def test_manifest_inventory(self):
        manifest = json.loads((TOOL.parent / "tests/fixtures/replay-families.json").read_text())
        counts = manifest["families"]
        paths = self.listing("--family", "all").decode().splitlines()
        self.assertEqual(len(paths), sum(counts.values()))
        self.assertEqual(Counter(map(ft_replay.fixture_family, paths)), counts)
        for family, count in counts.items():
            if family == "unclassified" or family.startswith("mixed:"):
                continue
            with self.subTest(family=family):
                listed = self.listing("--family", family).decode().splitlines()
                if family == "xt":
                    self.assertEqual(listed, manifest["xt"])
                self.assertEqual(len(listed), count)
                self.assertEqual(listed, [p for p in paths if ft_replay.fixture_family(p) == family])

    def test_default_is_fortinet_and_all_includes_ambiguous_paths(self):
        with tempfile.TemporaryDirectory() as root:
            files = ["tests/" + name for name in ("fortios.out", "exos.out", "exos-cdp.out", "unknown.txt")]
            for path in files:
                write(root, path, "")
            default = subprocess.check_output([sys.executable, "-B", str(TOOL), "inventory", "--root", root])
            self.assertEqual(default, b"tests/fortios.out\n")
            self.assertEqual(default, self.listing("--family", "ft", root=root))
            self.assertEqual(self.listing("--family", "xt", root=root), b"tests/exos.out\n")
            self.assertEqual(self.listing("--family", "all", root=root).decode().splitlines(), sorted(files))
            self.assertEqual(ft_replay.make_plan(root), ft_replay.make_plan(root, "ft"))

    def test_checkout_without_the_git_command(self):
        with tempfile.TemporaryDirectory() as work:
            root, no_git = Path(work, "tree"), Path(work, "bin")
            no_git.mkdir()
            write(root, ".git/HEAD", "ref: refs/heads/main\n")
            for path in ("tests/fortios.out", "release/tool.py", "docs/other.md"):
                write(root, path, "")
            with mock.patch.dict(os.environ, {"PATH": str(no_git)}):
                self.assertEqual(ft_replay.tree_files(root), ["release/tool.py", "tests/fortios.out"])
                self.assertIsNone(ft_replay.tree_commit(root))
            if shutil.which("git") and (REPO / ".git").exists():  # not in the product image; the tooling job has both
                clone = Path(work, "clone")
                subprocess.run(["git", "clone", "--quiet", str(REPO), str(clone)], check=True)
                tracked = subprocess.check_output(["git", "-C", str(clone), "ls-files"], text=True).splitlines()
                expected = sorted(f for f in tracked if f.startswith(ft_replay.PRODUCT_ROOTS))
                self.assertTrue(expected)
                self.assertEqual(ft_replay.tree_files(clone), expected)
                with mock.patch.dict(os.environ, {"PATH": str(no_git)}):
                    self.assertEqual(ft_replay.tree_files(clone), expected)
                    self.assertIsNone(ft_replay.tree_commit(clone))

    def test_real_switch_engine_evidence_is_named_even_without_vendor_token(self):
        plan = ft_replay.make_plan(REPO, "xt")
        real = {f for e in plan["inputs"] for f in e["files"]} | set(plan["unreplayable"])
        real = {p for p in real if "/switch-engine_33.7.1.6-patch1-32/" in p}
        self.assertEqual(len(real), 14)
        self.assertEqual([plan["unreplayable"][f] for f in sorted(real) if f in plan["unreplayable"]],
                         ["documentation", "documentation"])


class PlanTest(unittest.TestCase):
    def test_xt_policy_is_consumed_but_unreplayable_on_its_own(self):
        case = "components/netops-auditor/tests/fixtures/rules/exos.management.port-native/positive"
        policy = case + ".policy.json"
        with tempfile.TemporaryDirectory() as root:
            for path in (case + ".conf", policy):
                write(root, path, (REPO / path).read_text(encoding="utf-8"))
            plan = ft_replay.make_plan(root, "xt")
        observed = {"results": {case + ".conf": result()}}
        compared = ft_replay.compare(plan, observed, observed, [])
        self.assertEqual(len(compared["inputs"]), 1)
        self.assertTrue(compared["files"][policy]["consumed"])
        self.assertEqual(compared["files"][policy]["status"], "match")
        text = ft_replay.report(compared, plan).split("## Unreplayable files\n")[-1]
        self.assertIn(f"`{policy}`", text)
        self.assertIn(f"`{case}.conf`", text)

    def test_run_metadata_preserves_default_report(self):
        commits = {"old": "a" * 40, "new": "b" * 40}
        empty = {"results": {}}
        with tempfile.TemporaryDirectory() as root:
            for family in (*ft_replay.FAMILY_TOKENS, "all"):
                plan = ft_replay.make_plan(root, family)
                out = Path(root) / family
                _, text, rc = ft_replay.write_compare(plan, empty, empty, [], out, commits=commits)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads((out / "replay-metadata.json").read_text()), commits)
                if family == "ft":
                    self.assertEqual(text, ft_replay.report(ft_replay.compare(plan, empty, empty, []), plan))
                else:
                    for name, commit in commits.items():
                        self.assertIn(f"{name}: `{commit}`", text.split("##")[0])

    def test_bound_inputs_and_named_reasons(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, HELPER + "/index.json", json.dumps({
                "bound": {"command": "get system arp", "rc": 0, "lines": 2},
                "wrong_lines": {"command": "get system arp", "rc": 0, "lines": 9},
                "no_rc": {"command": "get system arp", "lines": 1}}))
            write(root, HELPER + "/bound.txt", "a\nb\n")
            write(root, HELPER + "/wrong_lines.txt", "a\n")
            write(root, HELPER + "/no_rc.txt", "a\n")
            write(root, HELPER + "/unbound.out", "a\n")
            write(root, HELPER + "/PROVENANCE.md", "captured\n")
            write(root, HELPER + "/expected.json", "{}")
            write(root, RULE + "/positive.conf", "config system global\nend\n")
            write(root, RULE + "/positive.policy.json", "{}")
            write(root, RULE + "/negative.conf", "config system global\nend\n")
            write(root, "components/netops-helper/tests/fixtures/real/cisco_ios/show.out", "x\n")
            write(root, "components/netops-helper/src/netops_helper/fortinet.json", "{}")
            plan = ft_replay.make_plan(root)
        self.assertEqual(len(plan["files"]), 10)  # neither another family nor product data
        inputs = {entry["id"]: entry for entry in plan["inputs"]}
        self.assertEqual(sorted(inputs), [RULE + "/negative.conf", RULE + "/positive.conf", HELPER + "/bound.txt"])
        self.assertEqual(inputs[HELPER + "/bound.txt"]["command"], "get system arp")
        self.assertEqual(inputs[RULE + "/positive.conf"]["policy"], RULE + "/positive.policy.json")
        self.assertEqual(plan["unreplayable"], {
            HELPER + "/PROVENANCE.md": "documentation", HELPER + "/expected.json": "stored_expectation",
            HELPER + "/no_rc.txt": "binding_incomplete", HELPER + "/unbound.out": "capture_without_command",
            HELPER + "/wrong_lines.txt": "binding_unreliable"})


COLLECTOR = "components/netops-auditor/tests/fixtures/fortiswitch/"
SN = "S000SSSS00000002"


def step(command, answer, prompt=b"FortiGate-60F $ "):
    return command.encode() + b"\r\r\n" + answer + b"\r\n" + prompt


class CollectorPlanTest(unittest.TestCase):
    def test_sessions_derived_steps_probes_and_identities(self):
        session = COLLECTOR + "fg60f/good/ro"
        with tempfile.TemporaryDirectory() as root:
            write(root, session + "/00-login.txt", "FortiGate-60F $ ")
            Path(root, session, "001-get_system_status.txt").write_bytes(step("get system status", b"Version: x"))
            Path(root, session, "002-show.txt").write_bytes(
                step("show full-configuration switch-controller managed-swi \x08tch " + SN, b"config"))
            Path(root, session, "003-lldp.txt").write_bytes(
                step("diagnose switch-controller switch-info lldp neighbors-summary " + SN, b"table"))
            write(root, COLLECTOR + "fg60f/live-ro/lldp_neighbors_detail_serial2.txt", "detail\n")
            write(root, COLLECTOR + "fg60f/live-ro/lldp_neighbors_summary_serial2.txt", "summary\n")
            Path(root, COLLECTOR + "derived/fg60f").mkdir(parents=True)
            Path(root, COLLECTOR + "derived/fg60f/cut.txt").write_bytes(
                b"show full-configuration switch-controller managed-switch " + SN.encode() + b"\r\r\nconf")
            Path(root, COLLECTOR + "derived/fg60f/other.txt").write_bytes(b"get system arp\r\r\nx")
            write(root, COLLECTOR + "fg60f/probe/ro-sa/00-login.txt", "FortiGate-60F $ ")
            Path(root, COLLECTOR + "fg60f/probe/ro-sa/001-help.txt").write_bytes(
                step("show full-configuration switch-controller ", b"acl  Configure ACL."))
            write(root, COLLECTOR + "PROVENANCE.md", "captured\n")
            write(root, COLLECTOR + "SHA256SUMS", "0  ./x\n")
            write(root, "components/netops-helper/tests/fixtures/fortiadc_x/status.out",
                  "host01 # Version:  FortiADC-KVM v7.6.7,build0676,260522 (GA.M)\n")
            write(root, "components/netops-helper/tests/fixtures/fortios_80f_routing_status.txt",
                  "Version: FortiGate-80F v8.0.2,build0251,260928 (GA.F)\nVersion: FortiGate-60F v7.6.8,build3744\n")
            plan = ft_replay.make_plan(root)
        inputs = {entry["id"]: entry for entry in plan["inputs"]}
        sessions = [entry for entry in plan["inputs"] if entry["kind"] == "collector" and not entry["replace"]]
        self.assertEqual([entry["id"] for entry in sessions], [session + "#" + SN])
        self.assertEqual(sessions[0]["live_detail"], COLLECTOR + "fg60f/live-ro/lldp_neighbors_detail_serial2.txt")
        derived = inputs[COLLECTOR + "derived/fg60f/cut.txt"]
        self.assertEqual((derived["session"], derived["serial"], derived["replace"]["how"]), (session, SN, "step"))
        live = inputs[COLLECTOR + "fg60f/live-ro/lldp_neighbors_summary_serial2.txt"]
        self.assertEqual(live["replace"]["echo"], "diagnose switch-controller switch-info lldp neighbors-summary " + SN)
        adc = inputs["components/netops-helper/tests/fixtures/fortiadc_x/status.out"]
        self.assertEqual((adc["kind"], adc["os"], adc["family"]), ("identity", "fortiadc", "FortiADC"))
        self.assertEqual(plan["unreplayable"], {
            COLLECTOR + "PROVENANCE.md": "documentation", COLLECTOR + "SHA256SUMS": "checksum_list",
            COLLECTOR + "derived/fg60f/other.txt": "collector_unbound",
            COLLECTOR + "fg60f/probe/ro-sa/00-login.txt": "help_probe",
            COLLECTOR + "fg60f/probe/ro-sa/001-help.txt": "help_probe",
            # two version records: not one identity
            "components/netops-helper/tests/fixtures/fortios_80f_routing_status.txt": "capture_without_command"})


class ConsumedTest(unittest.TestCase):
    def test_bound_collector_steps_count_as_consumed_only_when_served_to_a_sent_command(self):
        session = COLLECTOR + "fg60f/good/ro"
        show = "show full-configuration switch-controller managed-switch " + SN
        with tempfile.TemporaryDirectory() as root:
            write(root, session + "/00-login.txt", "FortiGate-60F $ ")
            Path(root, session, "001-status.txt").write_bytes(step("get system status", b"Version: x"))
            Path(root, session, "002-show.txt").write_bytes(step(show, b"config"))
            Path(root, session, "003-status-again.txt").write_bytes(step("get system status", b"Version: y"))
            Path(root, session, "004-arp.txt").write_bytes(step("get system arp", b"table"))
            plan = ft_replay.make_plan(root)
        [entry] = plan["inputs"]
        sent = {"sent": ["get system status", show]}
        same = {"results": {entry["id"]: result("collect:fortiswitch", command=sent)}}
        compared = ft_replay.compare(plan, same, same, [])
        files = {path.rsplit("/", 1)[1]: item for path, item in compared["files"].items()}
        self.assertEqual({name: item["status"] for name, item in files.items()}, dict.fromkeys(files, "match"))
        self.assertEqual({name: item["consumed"] for name, item in files.items()}, {
            "00-login.txt": True, "001-status.txt": True, "002-show.txt": True, "003-status-again.txt": False,
            "004-arp.txt": False})
        self.assertEqual(files["003-status-again.txt"]["not_consumed"], ["duplicate_echo"])
        self.assertEqual(files["004-arp.txt"]["not_consumed"], ["step_not_sent"])
        text = ft_replay.report(compared, plan)
        self.assertIn("| FortiSwitch | 5 | 3 | 5 | 0 | 0 | 0 | - | 0 |", text)
        self.assertIn("- `%s/003-status-again.txt`: duplicate_echo" % session, text)
        self.assertIn("- `%s/004-arp.txt`: step_not_sent" % session, text)


class RefusalTest(unittest.TestCase):
    """Low 1: only an error of a product class raised inside the product is an observed refusal."""

    def test_product_error_is_a_refusal_and_a_harness_error_is_not(self):
        with tempfile.TemporaryDirectory() as root:
            module = Path(root, "src", "replay_product_probe.py")
            module.parent.mkdir()
            module.write_text("def refuse():\n    raise ValueError('refused by the product')\n"
                              "def broken():\n    return {}['missing']\n")
            sys.path.insert(0, str(module.parent))
            try:
                import replay_product_probe as product
            finally:
                sys.path.remove(str(module.parent))
            roots = ft_replay.product_roots(root)
            try:
                product.refuse()
            except ValueError as exc:
                self.assertEqual(ft_replay.refusal(exc, roots)["error"], "ValueError")
            try:
                product.broken()  # a lookup bug inside the product is not a refusal either
            except KeyError as exc:
                with self.assertRaises(ft_replay.HarnessError):
                    ft_replay.refusal(exc, roots)
            for call in (lambda: product.refuse(1), lambda: product.missing(), lambda: int("x")):
                try:
                    call()  # changed signature, missing attribute, error raised by the harness itself
                except Exception as exc:
                    with self.assertRaises(ft_replay.HarnessError):
                        ft_replay.refusal(exc, roots)
                else:
                    self.fail("no error")
            sys.modules.pop("replay_product_probe", None)


class CompareTest(unittest.TestCase):
    ENTRY = {"id": "capture", "kind": "helper_read", "os": "fortios", "family": "FortiOS", "files": ["capture"]}

    def run_compare(self, old, new, declared=(DECLARED,), entry=None):
        """The CLI with the declaration file; returns (rc, status of the input)."""
        plan = {"files": ["capture"], "inputs": [entry or self.ENTRY], "unreplayable": {}}
        with tempfile.TemporaryDirectory() as work:
            documents = {"plan": plan, "old": {"results": old}, "new": {"results": new},
                         "declared": {"from": "2.0.0", "to": "2.0.1", "changes": [], "behavior": list(declared)}}
            for name, document in documents.items():
                Path(work, name + ".json").write_text(json.dumps(document), encoding="utf-8")
            command = [sys.executable, "-B", str(TOOL), "compare"]
            for name in documents:
                command += ["--" + name, str(Path(work, name + ".json"))]
            done = subprocess.run(command + ["--out", str(Path(work, "out"))], capture_output=True, text=True)
            self.assertIn(done.returncode, (0, 1), done.stderr)
            rows = json.loads(Path(work, "out", "replay-result.json").read_text())["inputs"]
        return done.returncode, rows[0]["status"]

    def test_xt_platform_change_cannot_cover_a_regression(self):
        declared = [dict(DECLARED, families=["exos"], aspect="state", point="platform",
                         before={"result_platform": "old"}, after={"result_platform": "new"},
                         reason="Test the output boundary of the ID transition.")]
        entry = dict(self.ENTRY, os="exos", family="exos")
        old = result("version", state={"result_platform": "old", "count": 1})
        new = result("version", state={"result_platform": "new", "count": 1})

        def compare():
            return self.run_compare({"capture": old}, {"capture": new}, declared, entry)

        self.assertEqual(compare(), (0, "declared"))
        new["aspects"]["state"]["count"] = 2
        self.assertEqual(compare(), (1, "undeclared"))
        new["aspects"]["state"]["count"] = 1
        new["aspects"]["masking"] = {"value": 2}
        self.assertEqual(compare(), (1, "undeclared"))

    def test_xt_id_transition_pairs_by_structured_fields_not_by_reason(self):
        reason = "Switch Engine targets report the canonical ID exos."
        declared = dict(DECLARED, families=["exos"], aspect="state", point="platform",
                        before={"result_platform": "extreme_exos"}, after={"result_platform": "exos"},
                        reason=reason)
        entry = dict(self.ENTRY, os="exos", family="exos")
        old = {"capture": result("version", state={"result_platform": "extreme_exos", "count": 1})}
        new = {"capture": result("version", state={"result_platform": "exos", "count": 1})}
        # The reason carries no replay token; the structured fields alone pair the transition.
        self.assertEqual(self.run_compare(old, new, (declared,), entry), (0, "declared"))
        # The same reason text with other structured fields never pairs it.
        for other in ({"families": ["fabric_engine"]}, {"operation": "auditor_collect"}, {"aspect": "masking"},
                      {"point": "summary"}, {"after": {"result_platform": "fabric_engine"}},
                      {"before": {"platform": "extreme_exos"}, "after": {"platform": "exos"}}):
            with self.subTest(other=other):
                self.assertEqual(self.run_compare(old, new, (dict(declared, **other),), entry), (1, "undeclared"))

    def test_same_result_is_a_match(self):
        self.assertEqual(self.run_compare({"capture": result()}, {"capture": result()}), (0, "match"))

    def test_declared_difference_passes(self):
        old = result(completeness={"status": "ok", "complete": True})
        new = result(completeness={"status": "incomplete", "complete": False})
        self.assertEqual(self.run_compare({"capture": old}, {"capture": new}), (0, "declared"))

    def test_undeclared_difference_fails(self):
        old = result(parser={"records_sha256": "a"})
        new = result(parser={"records_sha256": "b"})
        self.assertEqual(self.run_compare({"capture": old}, {"capture": new}), (1, "undeclared"))

    def test_declaration_of_another_point_family_or_value_does_not_cover_it(self):
        old = result(completeness={"status": "ok", "complete": True})
        new = result(completeness={"status": "incomplete", "complete": False})
        other_point = ({"capture": result("wtp_status", **old["aspects"])},
                       {"capture": result("wtp_status", **new["aspects"])})
        self.assertEqual(self.run_compare(*other_point), (1, "undeclared"))
        adc = dict(self.ENTRY, os="fortiadc", family="FortiADC")
        self.assertEqual(self.run_compare({"capture": old}, {"capture": new}, entry=adc), (1, "undeclared"))
        other_value = result(completeness={"status": "unparsed", "complete": False})
        self.assertEqual(self.run_compare({"capture": old}, {"capture": other_value}), (1, "undeclared"))
        self.assertEqual(self.run_compare({"capture": old}, {"capture": new}, declared=()), (1, "undeclared"))

    def test_incomplete_fixture_is_not_a_match(self):
        missing = {"point": "extender_list", "aspects": {k: v for k, v in ASPECTS.items() if k != "audit"}}
        self.assertEqual(self.run_compare({"capture": result()}, {"capture": missing}), (1, "incomplete"))
        self.assertEqual(self.run_compare({"capture": result()}, {}), (1, "incomplete"))
        harness = {"harness_error": {"error": "OSError", "error_sha256": "0" * 64}}
        self.assertEqual(self.run_compare({"capture": harness}, {"capture": harness}), (1, "incomplete"))

    def test_scalar_or_unshared_declaration_covers_only_equal_values(self):
        old = result(parser={"records_sha256": "a"})
        new = result(parser={"records_sha256": "b"})
        scalar = dict(DECLARED, aspect="parser", before="x", after="y")
        self.assertEqual(self.run_compare({"capture": old}, {"capture": new}, declared=(scalar,)), (1, "undeclared"))
        unshared = dict(DECLARED, aspect="parser", before={"other": 1}, after={"other": 2})
        self.assertEqual(self.run_compare({"capture": old}, {"capture": new}, declared=(unshared,)), (1, "undeclared"))
        exact = dict(DECLARED, aspect="parser", before={"records_sha256": "a"}, after={"records_sha256": "b"})
        self.assertEqual(self.run_compare({"capture": old}, {"capture": new}, declared=(exact,)), (0, "declared"))
        scalar_old, scalar_new = result(parser="a"), result(parser="b")
        same = dict(DECLARED, aspect="parser", before="a", after="b")
        self.assertEqual(self.run_compare({"capture": scalar_old}, {"capture": scalar_new}, declared=(same,)),
                         (0, "declared"))
        self.assertEqual(self.run_compare({"capture": scalar_old}, {"capture": scalar_new}, declared=(scalar,)),
                         (1, "undeclared"))

    def test_aspects_not_evaluated_are_gaps_not_matches(self):
        gap = {ft_replay.NOT_EVALUATED: "no identity"}
        old, new = result(audit=gap, firmware_support=gap), result(audit=gap, firmware_support=gap)
        plan = {"files": ["capture"], "inputs": [self.ENTRY], "unreplayable": {}}
        rows = ft_replay.compare(plan, {"results": {"capture": old}}, {"results": {"capture": new}}, [])["inputs"]
        self.assertEqual((rows[0]["status"], rows[0]["not_compared"]),
                         ("match", {"audit": "no identity", "firmware_support": "no identity"}))
        text = ft_replay.report(ft_replay.compare(plan, {"results": {"capture": old}},
                                                  {"results": {"capture": new}}, []), plan)
        self.assertIn("| audit | 0 | 1 | helper_read: 1 (no identity) |", text)
        self.assertIn("| FortiOS | 1 | 1 | 0 | 0 | 0 | 2 | 0 |", text)
        nothing = {"point": "extender_list", "aspects": {aspect: gap for aspect in ft_replay.ASPECTS}}
        self.assertEqual(self.run_compare({"capture": nothing}, {"capture": nothing}), (1, "incomplete"))

    def test_query_missing_in_one_tree_is_a_difference(self):
        gone = {"unreplayable": "query_not_in_catalogue"}
        self.assertEqual(self.run_compare({"capture": result()}, {"capture": gone}), (1, "undeclared"))
        self.assertEqual(self.run_compare({"capture": gone}, {"capture": gone}), (0, "unreplayable"))


class ScrubTest(unittest.TestCase):
    def test_run_fields_go_only_at_their_place_in_the_collect_report(self):
        evidence = {"since": "2026-01-01", "at": "port2", "time": "12:00", "store": "/var/<work>/audit.sqlite"}
        report = {"run_id": 7, "started_at": "t0", "tenant": "replay", "summary": {"total": 1, "time": "x"},
                  "collection": {"collected_at": "t1", "channel": "ssh", "source": "/w/run/x"},
                  "findings": [{"rule_id": "r", "evidence": dict(evidence)}],
                  "coverage": {"until": "t2"}, "warnings": [{"since": "8.0"}]}
        scrubbed = ft_replay._scrub(report, "/w/run")
        self.assertEqual(scrubbed["findings"], [{"rule_id": "r", "evidence": evidence}])
        self.assertEqual((scrubbed["summary"], scrubbed["coverage"], scrubbed["warnings"]),
                         ({"total": 1, "time": "x"}, {"until": "t2"}, [{"since": "8.0"}]))
        self.assertEqual(scrubbed["collection"], {"channel": "ssh", "source": "<work>/x"})
        self.assertNotIn("run_id", scrubbed)
        self.assertNotIn("started_at", scrubbed)
        self.assertEqual(ft_replay._scrub("error in /w/run/a", "/w/run"), "error in <work>/a")

    def test_a_differing_field_named_like_a_run_field_inside_a_finding_is_a_difference(self):
        def collected(since):
            return ft_replay._scrub({"run_id": since, "findings": [{"evidence": {"since": since}}]}, "/w")
        self.assertEqual(collected("a")["findings"][0]["evidence"]["since"], "a")
        self.assertNotEqual(collected("a"), collected("b"))


PRODUCT_CHECK = "import netops_auditor.cli, netops_helper.engine, netops_core.plugins.ft.disclosure.config_fortiadc"
RULES = "components/netops-auditor/tests/fixtures/rules/fortios.mgmt.admin-no-trusthost"
INTERFACES = "components/netops-helper/tests/fixtures/real/fortinet/fortigate80f_8.0.2"
FORTISWITCH = "components/netops-auditor/tests/fixtures/fortiswitch/fg60f-7.6.9"
ADC_STATUS = "components/netops-helper/tests/fixtures/fortiadc_adc_health/status.out"
FOS_STATUS = "components/netops-helper/tests/fixtures/real/fortinet/fortigate80f_8.0.3_build0253/status.txt"


def product_environment():
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    env["PYTHONPATH"] = os.pathsep.join(str(REPO / r) for r in ft_replay.SOURCE_ROOTS)
    return env


def product_missing():
    """None when the product of this tree imports with this interpreter, else the missing third-party module."""
    done = subprocess.run([sys.executable, "-B", "-c", PRODUCT_CHECK], env=product_environment(), cwd=str(REPO),
                          capture_output=True, text=True)
    if done.returncode == 0:
        return None
    if "ModuleNotFoundError" in done.stderr and "netops" not in done.stderr.splitlines()[-1]:
        return done.stderr.splitlines()[-1]
    raise AssertionError("the product of this tree does not import: " + done.stderr[-2000:])


class WorkerTest(unittest.TestCase):
    """Low 3: the worker over a small synthetic input tree (copies of real fixtures) with the product of this tree.

    A worker that returned constant aspects, or dropped the input, fails: the inputs differ in exactly the aspects
    asserted below. Needs the product's dependencies (the engine image); the tooling leg without them skips."""

    @classmethod
    def setUpClass(cls):
        missing = product_missing()
        if missing:
            raise unittest.SkipTest("product dependencies are not installed: " + missing)
        cls.work = tempfile.mkdtemp(prefix="ft-replay-test-")
        inputs = Path(cls.work, "inputs")
        for source in (RULES + "/positive.conf", RULES + "/negative.conf", INTERFACES + "/index.json",
                       INTERFACES + "/system_interfaces.txt", ADC_STATUS):
            target = inputs / source
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO / source, target)
        # An identity capture of the same session next to the Helper capture: audit and firmware_support evaluated.
        shutil.copyfile(REPO / FOS_STATUS, inputs / INTERFACES / "status.txt")
        for session in ("good/ro", "bad/sa", "live-ro"):
            shutil.copytree(REPO / FORTISWITCH / session, inputs / FORTISWITCH / session)
        cls.plan = ft_replay.make_plan(inputs)
        plan_path = Path(cls.work, "plan.json")
        plan_path.write_text(json.dumps(cls.plan))
        out = Path(cls.work, "worker.json")
        rc = ft_replay.run_worker(sys.executable, REPO, plan_path, inputs, out)
        assert rc == 0, rc
        cls.results = json.loads(out.read_text())["results"]
        cls.ids = {entry["kind"] + ":" + "/".join(entry["id"].split("/")[-2 if "#" in entry["id"] else -1:]):
                   entry["id"] for entry in cls.plan["inputs"]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(getattr(cls, "work", ""), ignore_errors=True)

    def aspects(self, key):
        result = self.results[self.ids[key]]
        self.assertNotIn("harness_error", result)
        self.assertEqual(set(result["aspects"]), set(ft_replay.ASPECTS))
        return result["aspects"]

    def test_xt_worker_uses_the_captured_answers(self):
        plan = ft_replay.make_plan(REPO, "xt")
        chosen = [e for e in plan["inputs"] if e["kind"] == "collector" or
                  "/switch-engine_33.7.1.6-patch1-32/" in e["path"]]
        with tempfile.TemporaryDirectory() as work:
            path, out = Path(work, "plan.json"), Path(work, "observed.json")
            path.write_text(json.dumps({"inputs": chosen}))
            Path(work, "helper").mkdir(mode=0o700)
            self.assertEqual(ft_replay.run_worker(sys.executable, REPO, path, REPO, out, work), 0)
            observed = json.loads(out.read_text())["results"]
        self.assertEqual({e["os"] for e in chosen if e["kind"] == "collector"}, {"exos", "fabric_engine"})
        for entry in chosen:
            record = observed[entry["id"]]
            self.assertIn("aspects", record, entry["id"])
            aspects = record["aspects"]
            if entry["kind"] == "identity":
                self.assertTrue(aspects["state"]["verified"])
                self.assertEqual(aspects["firmware_support"]["status"], "tested")
            elif entry["kind"] == "collector":
                self.assertTrue(aspects["command"]["sent"])
                self.assertTrue(aspects["state"]["states"])
            else:
                self.assertIn(entry["command"], aspects["audit"]["asked"])
                self.assertEqual(aspects["state"]["result_platform"], "exos")
                if entry["path"].endswith("log-iso-date-refused.out"):
                    self.assertFalse(aspects["state"]["read_complete"])

    def test_every_input_is_bound_and_replayed(self):
        self.assertEqual(sorted(self.ids), [
            "auditor_rule:negative.conf", "auditor_rule:positive.conf",
            "collector:bad/sa#S000SSSS00000002", "collector:good/ro#S000SSSS00000002",
            "collector:lldp_neighbors_summary_serial2.txt", "helper_read:system_interfaces.txt", "identity:status.out",
            "identity:status.txt"])
        self.assertEqual(sorted(self.results), sorted(self.ids.values()))

    def test_rule_findings_follow_the_configuration(self):
        positive, negative = self.aspects("auditor_rule:positive.conf"), self.aspects("auditor_rule:negative.conf")
        self.assertIn("fortios.mgmt.admin-no-trusthost", {hit["rule"] for hit in positive["audit"]["findings"]})
        self.assertNotIn("fortios.mgmt.admin-no-trusthost", {hit["rule"] for hit in negative["audit"]["findings"]})
        self.assertNotEqual(positive["parser"], negative["parser"])
        self.assertEqual(positive["command"], {ft_replay.NOT_EVALUATED: "a file audit sends no command"})

    def test_helper_read_with_the_identity_of_its_directory(self):
        aspects = self.aspects("helper_read:system_interfaces.txt")
        self.assertEqual(aspects["command"]["policy"]["command"], "get system interface")
        self.assertTrue(any(item.get("record_count") for item in aspects["parser"]), aspects["parser"])
        support = aspects["firmware_support"]
        self.assertEqual(support["firmware_support"]["status"], "untested")
        self.assertEqual(support["verify_identity"]["found"][1:], ["8.0.3", "0253"])
        self.assertIsNone(ft_replay.not_compared(aspects["audit"]))
        self.assertIn("get system interface", aspects["audit"]["asked"])
        self.assertTrue(aspects["audit"]["events"], aspects["audit"])

    def test_collected_sessions_differ_by_their_answers(self):
        good = self.aspects("collector:good/ro#S000SSSS00000002")
        bad = self.aspects("collector:bad/sa#S000SSSS00000002")
        for aspects in (good, bad):
            self.assertEqual(aspects["command"]["sent"][0], "get system status")
            self.assertEqual(aspects["command"]["unanswered"], [])
            self.assertIn(aspects["state"]["exit"], (0, 3))
            self.assertTrue(aspects["parser"]["snapshot_sha256"])
        rules = {finding["rule_id"] for finding in bad["audit"]["findings"]}
        self.assertIn("fortiswitch.scope.custom-command", rules)
        self.assertNotIn("fortiswitch.scope.custom-command", {f["rule_id"] for f in good["audit"]["findings"]})
        self.assertNotEqual(good["parser"], bad["parser"])
        # The live LLDP summary of the same switch replaces the session's summary step; it was sent and answered.
        live = self.aspects("collector:lldp_neighbors_summary_serial2.txt")
        self.assertEqual((live["command"]["sent"], live["command"]["unanswered"]), (good["command"]["sent"], []))

    def test_fortiadc_identity_through_the_rules_and_triage_slb(self):
        aspects = self.aspects("identity:status.out")
        rules = aspects["firmware_support"]["rules"]
        triage = aspects["firmware_support"]["triage_slb"]
        self.assertEqual(aspects["parser"]["found"], ["FortiADC-KVM", "7.6.7", "0676"])
        self.assertTrue(rules and triage["firmware_support"], aspects["firmware_support"])
        self.assertEqual(triage["firmware_support"], rules)
        self.assertEqual(aspects["command"]["triage_slb"][0], "get system status")


if __name__ == "__main__":
    unittest.main(verbosity=2)
