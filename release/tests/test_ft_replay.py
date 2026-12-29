"""Fixture replay (Fortinet, Extreme, Linux, Ruckus, Cisco, Arista, Juniper): plan of a synthetic tree, the comparison
against the declared differences and the worker over a small synthetic input tree replayed with the product of this tree."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import functools
import hashlib
import importlib
import json
import os
import re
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


class AliasTest(unittest.TestCase):
    def test_the_conversions_of_the_replay_agree_with_the_platform_table(self):
        # The replay keeps its own short conversions, because it compares two trees; they only pair inputs.
        roots = [str(REPO / "src"), str(REPO / "components/netops-core/src")]
        with mock.patch.dict(sys.modules), mock.patch.object(sys, "path", roots + sys.path):
            platforms = importlib.import_module("netops_core.platforms")
        for name, profile in ft_replay.PROFILE.items():
            with self.subTest(name=name):
                self.assertEqual(platforms.normalize(name), platforms.normalize(profile))
        for path, system in (("fabric-engine", "fabric_engine"), ("fabric_engine", "fabric_engine"),
                             ("voss", "fabric_engine"), ("exos", "exos"), ("extreme_exos", "exos")):
            with self.subTest(path=path):
                self.assertEqual(ft_replay.os_of(f"components/netops-helper/tests/fixtures/{path}/show.txt"), system)
                self.assertEqual(platforms.normalize(path) if path != "fabric-engine"
                                 else platforms.AUDITOR_IDS[path], system)


class FamilyTest(unittest.TestCase):
    def listing(self, *args, root=REPO):
        return subprocess.check_output([sys.executable, "-B", str(TOOL), "--list", "--root", str(root), *args])

    def test_manifest_inventory(self):
        manifest = json.loads((TOOL.parent / "tests/fixtures/replay-families.json").read_text())
        counts = manifest["families"]
        paths = self.listing("--family", "all").decode().splitlines()
        for family, entries in (("all", paths), ("xt", manifest["xt"])):
            digest = hashlib.sha256(("\n".join(entries) + "\n").encode()).hexdigest()
            self.assertEqual(digest, manifest["paths_sha256"][family], family)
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


SCENARIOS = "components/netops-helper/tests/fixtures/real/scenarios/"
MANIFEST_DIRS = {
    "lx": {"real/linux-bond-20261204": 13, "real/linux-links-routes-20261125": 7, "real/linux-route-attributes": 4,
           "real/linux_history_20261127": 4},
    "ru": {"real/ruckus_history_20261127": 2, "ruckus_wireless_inventory": 23, "ruckus_wireless_mesh": 7,
           "ruckus_wireless_network_services": 14, "ruckus_wireless_path": 6},
    "c9800": {"real/c9800_wireless_controller": 24},
}


@functools.cache
def device_plans():
    return {family: ft_replay.make_plan(REPO, family) for family in (*MANIFEST_DIRS, *ft_replay.CLI_FAMILIES)}


class DevicePlanTest(unittest.TestCase):
    """The recorded inputs of the lx and ru families and of the Catalyst 9800 set in this tree."""

    @classmethod
    def setUpClass(cls):
        cls.plans = device_plans()

    def test_counts_by_source(self):
        counts = {family: Counter((e["kind"], e["os"]) for e in plan["inputs"]) for family, plan in self.plans.items()}
        self.assertEqual(counts["lx"], {("auditor_rule", "linux"): 84, ("auditor_run", "linux"): 2,
                                        ("helper_read", "linux"): 34 + 28})
        self.assertEqual(counts["ru"], {("auditor_rule", "ruckus"): 57, ("collector", "ruckus_unleashed"): 1,
                                        ("collector", "ruckus_zoneflex"): 1, ("helper_read", "ruckus_zoneflex"): 44 + 5,
                                        ("helper_read", "ruckus_unleashed"): 52})
        self.assertEqual(counts["c9800"], {("helper_read", "cisco_xe"): 24})
        self.assertEqual({e["identity"] for e in self.plans["c9800"]["inputs"]}, {C9800_VERSION})
        scenarios = [e for e in self.plans["lx"]["inputs"] if e["path"].startswith(SCENARIOS)]
        self.assertEqual(len(scenarios), 34)
        self.assertEqual(sum(1 for e in scenarios if e["identity_keys"]), 31)
        zoneflex = [e for e in self.plans["ru"]["inputs"] if e["path"] == ft_replay.ZONEFLEX_HELPER]
        self.assertEqual(len(zoneflex), 42 + 2)
        self.assertEqual({e["id"]: e["query"] for e in zoneflex if e["command"] == "get wlanlist"},
                         {WHOLE_WLANS: "wlans", WHOLE_CLIENTS: "clients"})

    def test_every_other_file_has_a_named_reason(self):
        for family, plan in self.plans.items():
            with self.subTest(family=family):
                bound = {path for entry in plan["inputs"] for path in entry["files"]}
                self.assertEqual(set(plan["files"]) - bound, set(plan["unreplayable"]))
                self.assertLessEqual(set(plan["unreplayable"].values()), set(ft_replay.REASONS))
        self.assertEqual(self.plans["c9800"]["unreplayable"], {
            ft_replay.C9800_DIR + "PROVENANCE.md": "documentation", CLIENTS_ALT: "command_not_recorded"})
        switches = [p for p, reason in self.plans["ru"]["unreplayable"].items() if reason == "foreign_device"]
        self.assertEqual(len(switches), 14)

    def test_manifests_name_only_commands_that_the_capture_or_its_provenance_states(self):
        fixtures = REPO / ft_replay.HELPER_FIXTURES
        for directory, count in (item for dirs in MANIFEST_DIRS.values() for item in dirs.items()):
            listed = json.loads((fixtures / directory / "commands.json").read_text())
            self.assertEqual(len(listed), count, directory)
            provenance = (fixtures / directory / "PROVENANCE.md").read_text()
            for name, item in listed.items():
                with self.subTest(directory=directory, name=name):
                    self.assertEqual(set(item) - {"source", "captured_command"}, {"command", "rc", "bytes"})
                    capture = (fixtures / directory / name).read_bytes()
                    self.assertEqual(item["bytes"], len(capture))
                    if "::" in item.get("source", ""):
                        self.assert_paired_by_the_named_test(name.removesuffix(".out"), item, capture.decode())
                        continue
                    if "source" in item:  # the row of this very file states the command, not a text elsewhere
                        row, = [line for line in provenance.splitlines() if line.startswith(f"| {name} |")]
                        self.assertIn(item["command"], row)
                        continue
                    first = capture.split(b"\n", 1)[0].decode().strip()
                    stated = item["command"].replace("bond7", "<name>") if "-dev-" in name else item["command"]
                    stated = re.sub(r"( dev )\S+$", r"\1<name>", stated)
                    self.assertTrue(first == item["command"] or stated in provenance, item["command"])

    def assert_paired_by_the_named_test(self, stem, item, capture):
        """The named Helper test replays this capture as the answer of this command."""
        path, name = item["source"].split("::")
        self.assertEqual(path, "tests/test_c9800_wireless_controller.py")
        block, = [part for part in (REPO / "components/netops-helper" / path).read_text().split("\n\n\n")
                  if f"def {name}(" in part]
        self.assertIn(f'"{stem}"', block)
        paired = re.search(r'\("(c9800_\w+)", "%s"' % stem, block)
        catalogue = (REPO / "components/netops-core/src/netops_core/plugins/cs/read/query_catalog/cisco.py").read_text()
        commands = dict(re.findall(r'"(c9800_\w+)": Query\("([^"]+)"', catalogue))
        literal = block.replace("{dotted}", capture.split("\n", 1)[0].split()[-1])
        self.assertTrue(item["command"] == commands.get(paired[1] if paired else "c9800_" + stem)
                        or f'"{item["command"]}"' in literal, item["command"])

    def test_c9800_lists_only_its_directory(self):
        files = self.plans["c9800"]["files"]
        self.assertEqual(len(files), 27)
        self.assertTrue(all(path.startswith(ft_replay.C9800_DIR) for path in files))

    def test_unlisted_changed_and_incomplete_captures_are_not_guessed(self):
        directory = ft_replay.HELPER_FIXTURES + "real/linux_history_1/"
        with tempfile.TemporaryDirectory() as root:
            for name in ("links.out", "routes.out", "fdb.out", "neighbors.out"):
                write(root, directory + name, "text\n")
            write(root, directory + "commands.json", json.dumps({
                "links.out": {"command": "ip -brief link", "rc": None, "bytes": 5},
                "routes.out": {"command": "ip route show", "rc": 0, "bytes": 6},
                "fdb.out": {"command": "bridge fdb show", "bytes": 5}}))
            plan = ft_replay.make_plan(root, "lx")
        self.assertEqual([(e["path"], e["rc"]) for e in plan["inputs"]], [(directory + "links.out", None)])
        self.assertEqual(plan["unreplayable"], {
            directory + "routes.out": "binding_unreliable", directory + "fdb.out": "binding_incomplete",
            directory + "neighbors.out": "command_not_recorded"})

    def test_an_invalid_identity_leaves_it_and_its_dependents_incomplete(self):
        captures = {"cisco_xe": ("c9800", ft_replay.C9800_DIR, "version.out", "show version", "wlans.out",
                                 "show wlan summary"),
                    "ruckus_unleashed": ("ru", ft_replay.HELPER_FIXTURES + "ruckus_wireless_inventory/",
                                         "show_sysinfo.out", "show sysinfo", "show_ap_all.out", "show ap all")}
        for profile, (family, directory, identity, version, other, command) in captures.items():
            good = {"command": version, "rc": None, "bytes": 5}
            for item, stored, reason in ((good, True, None), (dict(good, bytes=6), True, "binding_unreliable"),
                                         ({"command": version, "bytes": 5}, True, "binding_incomplete"),
                                         (good, False, "binding_unreliable")):
                with self.subTest(profile=profile, item=item, stored=stored), tempfile.TemporaryDirectory() as root:
                    for name in (other, "changed.out", *([identity] if stored else [])):
                        write(root, directory + name, "text\n")
                    write(root, directory + "commands.json", json.dumps({
                        identity: item, other: {"command": command, "rc": None, "bytes": 5},
                        "changed.out": {"command": command, "rc": None, "bytes": 9}}))
                    plan = ft_replay.make_plan(root, family)
                    observed = {"results": {} if reason else {e["id"]: result() for e in plan["inputs"]}}
                    compared, text, rc = ft_replay.write_compare(plan, observed, observed, [], Path(root, "out"))
                    self.assertEqual(plan["unreplayable"], {directory + "changed.out": "binding_unreliable"})
                    self.assertEqual({row["id"]: row["status"] for row in compared["inputs"]},
                                     dict.fromkeys((directory + identity, directory + other),
                                                   "incomplete" if reason else "match"))
                    self.assertEqual(rc, 1 if reason else 0)
                    if reason:
                        for row in compared["inputs"]:
                            self.assertEqual(row["details"], {"reason": reason, "identity": directory + identity})
                            self.assertIn(f"- incomplete `{row['id']}`: ", text)

    def test_the_client_parser_reads_the_capture_without_a_recorded_command(self):
        """`clients_alt.out` is not replayed; its variant of the client table (`WLAN 7`) stays covered here."""
        roots = [str(REPO / "src"), str(REPO / "components/netops-core/src")]
        with mock.patch.dict(sys.modules), mock.patch.object(sys, "path", roots + sys.path):
            c9800 = importlib.import_module("netops_core.plugins.cs.identity.c9800")
            total, rows, complete = c9800.client_summary((REPO / CLIENTS_ALT).read_text())
        self.assertEqual((total, complete), (1, True))
        self.assertEqual(rows, [{"mac": "00:00:5e:00:53:04", "ap_name": "host02", "wlan_id": 7, "state": "Run",
                                 "protocol": "11ac", "method": "None", "role": "Local"}])

    def test_parts_keep_every_input_once_and_sessions_together(self):
        inputs = self.plans["ru"]["inputs"]
        self.assertEqual(ft_replay.worker_count(1), 1)
        self.assertIn(ft_replay.worker_count(25), (1, 2))
        parts = ft_replay.worker_parts(inputs, 8)
        self.assertEqual(sorted(e["id"] for part in parts for e in part), sorted(e["id"] for e in inputs))
        place = {}
        for number, part in enumerate(parts):
            for entry in part:
                if entry["os"] == "ruckus_zoneflex" and entry["kind"] == "helper_read":
                    self.assertEqual(place.setdefault(ft_replay.zoneflex_group(entry), number), number)


REAL = ft_replay.HELPER_FIXTURES + "real/"


class CliPlanTest(unittest.TestCase):
    """The recorded inputs of Cisco, Arista and Juniper in this tree, and the shapes of their manifests."""

    def test_counts_by_system_and_manifest(self):
        plans = {family: device_plans()[family]["inputs"] for family in ft_replay.CLI_FAMILIES}
        counts = {family: Counter((e["kind"], e["os"]) for e in inputs) for family, inputs in plans.items()}
        self.assertEqual(counts["cs"], {
            ("auditor_rule", "cisco_ios"): 66, ("auditor_rule", "cisco_nxos"): 57, ("helper_read", "cisco_ios"): 159,
            ("helper_read", "cisco_nxos"): 129, ("helper_read", "cisco_xe"): 117 + 24})  # 24: Catalyst 9800
        self.assertEqual(counts["ar"], {("auditor_rule", "arista_eos"): 60, ("helper_read", "arista_eos"): 274})
        self.assertEqual(counts["ju"], {("auditor_rule", "juniper_junos"): 57,
                                        ("helper_read", "juniper_junos_els"): 105})
        reads = [e for inputs in plans.values() for e in inputs
                 if e["kind"] == "helper_read" and not e["path"].startswith(ft_replay.C9800_DIR)]
        indexed = [e for e in reads if e["manifest"].endswith(("/index.json", "/index-extra.json"))]
        self.assertEqual((len(reads), len(indexed)), (784, 647))
        self.assertEqual(sum(1 for e in reads if e["identity"] or e.get("identity_keys")), 719)
        for inputs in plans.values():
            self.assertEqual([key for key, n in Counter(e["id"] for e in inputs).items() if n > 1], [])

    def test_every_command_and_status_is_the_recorded_one(self):
        for family in ft_replay.CLI_FAMILIES:
            for entry in device_plans()[family]["inputs"]:
                if entry["kind"] != "helper_read" or entry["path"].startswith(ft_replay.C9800_DIR):
                    continue
                with self.subTest(input=entry["id"]):
                    recorded = {(item["command"], item["rc"]) for item in self.records(entry["manifest"])}
                    self.assertIn((entry["command"], entry["rc"]), recorded)

    @staticmethod
    @functools.cache
    def records(manifest):
        found, waiting = [], [json.loads((REPO / manifest).read_text())]
        while waiting:
            value = waiting.pop()
            if isinstance(value, dict) and "command" in value and "rc" in value:
                found.append(value)
            elif isinstance(value, (dict, list)):
                waiting += value.values() if isinstance(value, dict) else value
        return found

    def test_manifest_shapes_identities_and_reasons(self):
        ios, eos = REAL + "cisco_ios/one/", REAL + "arista_eos/two/"
        with tempfile.TemporaryDirectory() as root:
            write(root, ios + "index.json", json.dumps({
                "version": {"command": "show version", "rc": 0, "lines": 1},
                "clock": {"command": "show clock", "rc": 0, "lines": 1},
                "vlans": {"command": "show vlan brief", "rc": 0, "lines": 7},
                "users": {"rc": 0, "lines": 1}, "lost": {"command": "show arp", "rc": 0, "lines": 1}}))
            write(root, ios + "index-extra.json", json.dumps(
                {"utc": "x", "captures": {"arp": {"command": "show ip arp", "rc": 1, "lines": 1}}}))
            write(root, ios + "details.json", json.dumps({"command": "show interfaces", "rc": 0}))
            write(root, ios + "clock.json", json.dumps({"command": "show clock detail", "rc": 0}))
            for name in ("version", "clock", "vlans", "users", "arp", "details", "show_ip_route"):
                write(root, ios + name + ".txt", "text\n")
            write(root, ios + "device.json", json.dumps({"profile": "cisco_xe", "captures": [
                {"command": "show version", "role": "RO", "rc": 0, "stdout": "v"},
                {"command": "show version", "role": "ADMIN", "rc": 0, "stdout": "v"},
                {"command": "show clock", "role": "ADMIN", "rc": 0, "stdout": "c"}, {"command": "show arp", "rc": 0},
                {"command": "show vrf", "stdout": "no status"}]}))
            write(root, eos + "index.json", json.dumps({
                "version_ro": {"command": "show version", "rc": 0, "file": "v-ro.out", "role": "RO", "target": "a"},
                "version_admin": {"command": "show version", "rc": 0, "file": "v.out", "role": "ADMIN", "target": "a"},
                "vrf": {"command": "show vrf", "rc": 0, "file": "vrf.out", "role": "RO", "target": "a"},
                "other": {"command": "show vrf", "rc": 0, "file": "other.out", "role": "RO", "target": "b"},
                "inline": {"command": "show clock", "rc": 0, "text": "c"},
                "query": {"query": "users", "rc": 0, "text": "u"}}))
            for name in ("v-ro", "v", "vrf", "other"):
                write(root, eos + name + ".out", "text\n")
            cisco, arista = ft_replay.make_plan(root, "cs"), ft_replay.make_plan(root, "ar")
        self.assertEqual({e["id"].removeprefix(ios): (e["profile"], e["command"], e["rc"], e["identity"] or
                                                      e.get("identity_keys")) for e in cisco["inputs"]}, {
            "version.txt": ("cisco_ios", "show version", 0, ios + "version.txt"),
            "clock.txt": ("cisco_ios", "show clock", 0, ios + "version.txt"),
            "arp.txt": ("cisco_ios", "show ip arp", 1, None), "details.txt": ("cisco_ios", "show interfaces", 0, None),
            "device.json#captures/0": ("cisco_xe", "show version", 0, ["captures", 0, "stdout"]),
            "device.json#captures/1": ("cisco_xe", "show version", 0, ["captures", 1, "stdout"]),
            "device.json#captures/2": ("cisco_xe", "show clock", 0, ["captures", 1, "stdout"])})
        self.assertEqual({k.removeprefix(ios): v for k, v in cisco["unreplayable"].items()}, {
            "vlans.txt": "binding_unreliable", "users.txt": "binding_incomplete",
            "show_ip_route.txt": "capture_without_command", "clock.json": "capture_without_command"})
        self.assertEqual({e["id"].removeprefix(eos): e["identity"] for e in arista["inputs"]}, {
            "v-ro.out": eos + "v-ro.out", "v.out": eos + "v.out", "vrf.out": eos + "v-ro.out", "other.out": None,
            "index.json#inline": None})
        self.assertEqual(arista["unreplayable"], {})  # the index itself is bound by its other answers
        self.assertEqual(arista["unbound_answers"], {eos + "index.json#query": "binding_incomplete"})
        self.assertEqual(cisco["unbound_answers"], {ios + "device.json#captures/4": "binding_incomplete"})
        empty = {"results": {}}
        text = ft_replay.report(ft_replay.compare(arista, empty, empty, []), arista)
        self.assertIn(f"- `{eos}index.json#query`: binding_incomplete\n", text)

    def test_a_document_with_only_incomplete_answers_is_binding_incomplete(self):
        path = REAL + "cisco_ios/one/device.json"
        with tempfile.TemporaryDirectory() as root:
            write(root, path, json.dumps({"profile": "cisco_ios", "captures": [{"rc": 0, "stdout": "text"}]}))
            plan = ft_replay.make_plan(root, "cs")
        self.assertEqual((plan["inputs"], plan["unreplayable"]), ([], {path: "binding_incomplete"}))
        self.assertNotIn("unbound_answers", plan)

    def test_an_answer_whose_key_would_be_lost_never_replays_the_whole_file(self):
        item = {"command": "show version", "rc": 0}
        inline = {"index.json": {"one": dict(item, text="a"), "two": dict(item, text="b")}}
        stored = {"index.json": {"one": item, "two": item}, "captures.json": {"one": "a", "two": "b"}}
        for family, place, documents, lost in (
                ("xt", "real/exos_new", inline, "index.json"), ("ft", "real/fortinet/fgt", inline, "index.json"),
                *((family, "real/" + profile, stored, "captures.json") for family, profile in (
                    ("cs", "cisco_ios"), ("cs", "cisco_nxos"), ("ar", "arista_eos"), ("ju", "juniper_junos_els")))):
            directory = f"{ft_replay.HELPER_FIXTURES}{place}/"
            with self.subTest(place=place), tempfile.TemporaryDirectory() as root:
                for name, document in documents.items():
                    write(root, directory + name, json.dumps(document))
                plan = ft_replay.make_plan(root, family)
                self.assertEqual(plan["inputs"], [])
                self.assertEqual(plan["unreplayable"][directory + lost], "binding_incomplete")

    def test_a_new_extreme_directory_needs_no_change_of_the_tool(self):
        """Any Extreme directory with an index.json binds; the one the earlier recorded replays left out stays out."""
        places = {"fabric_engine_health_1/node": ("fabric_engine", "fabric_engine", None),
                  "real/voss/9.3.1.0": ("fabric_engine", "fabric_engine", None),
                  "real/exos_routing_1": ("extreme_exos", "exos", "version.out")}
        with tempfile.TemporaryDirectory() as root:
            for place in (*places, "real/lab_endpoints_20261110/exos"):
                directory = ft_replay.HELPER_FIXTURES + place + "/"
                write(root, directory + "index.json", json.dumps({
                    "version": {"command": "show version", "rc": 0, "lines": 1},
                    "cut": {"command": "show clock", "rc": 0, "lines": 3}}))
                write(root, directory + "version.out", "text\n")
                write(root, directory + "cut.out", "text\n")
            plan = ft_replay.make_plan(root, "xt")
        inputs = {e["path"].removeprefix(ft_replay.HELPER_FIXTURES): e for e in plan["inputs"]}
        self.assertEqual(sorted(inputs), sorted(place + "/version.out" for place in places))
        for place, (profile, system, identity) in places.items():
            entry = inputs[place + "/version.out"]
            self.assertEqual((entry["profile"], entry["os"], entry["family"]), (profile, system, system))
            self.assertEqual(entry["identity"], identity and f"{ft_replay.HELPER_FIXTURES}{place}/{identity}")
            self.assertEqual(plan["unreplayable"][f"{ft_replay.HELPER_FIXTURES}{place}/cut.out"], "binding_unreliable")

    def test_fabric_engine_answers_keep_the_recorded_exit_status(self):
        base = ft_replay.HELPER_FIXTURES + "fabric_engine/"
        inline, refused = base + "health_1/node/index.json", base + "health_1/refused/node/"
        with tempfile.TemporaryDirectory() as root:
            write(root, inline, json.dumps({
                "captured_from": {"model": "x"}, "clock": {"command": "show clock", "rc": 0, "text": "c"},
                "ntp": {"command": "show ntp", "rc": 1, "text": "% Invalid input"},
                "lost": {"command": "show ip arp", "text": "a"}}))
            write(root, base + "vm.json", json.dumps({"arp": {"command": "show ip arp", "text": "a"}}))
            write(root, refused + "index.json", json.dumps({"ntp": {"command": "show ntp", "rc": 1, "lines": 1}}))
            write(root, refused + "ntp.txt", "% Invalid input\n")
            plan = ft_replay.make_plan(root, "xt")
        self.assertEqual({e["id"]: (e["command"], e["rc"]) for e in plan["inputs"]}, {
            inline + "#clock": ("show clock", 0), inline + "#ntp": ("show ntp", 1),
            base + "vm.json#arp": ("show ip arp", 0), refused + "ntp.txt": ("show ntp", 1)})
        self.assertEqual(plan["unbound_answers"], {inline + "#lost": "binding_incomplete"})
        self.assertEqual(plan["unreplayable"], {})

    def test_every_measured_extreme_answer_is_bound_with_its_status(self):
        measured = {ft_replay.HELPER_FIXTURES + "fabric_engine/triage_9.3.1/": 143 + 22,  # 22 refused
                    ft_replay.HELPER_FIXTURES + "real/exos/triage_33.6.1.14/": 113,
                    ft_replay.HELPER_FIXTURES + "fabric_engine/triage_9.3.3.0/": 100 + 41,  # 41 refused
                    ft_replay.HELPER_FIXTURES + "real/exos/triage_33.7.1.6/": 49}
        plan = ft_replay.make_plan(REPO, "xt")
        for directory, count in measured.items():
            with self.subTest(directory=directory):
                recorded = Counter()
                for manifest in (REPO / directory).rglob("index.json"):
                    name = manifest.relative_to(REPO).as_posix()
                    recorded.update((name, item["command"], item["rc"])
                                    for item in json.loads(manifest.read_text()).values() if "command" in item)
                bound = Counter((e.get("manifest", e["path"]), e["command"], e["rc"]) for e in plan["inputs"]
                                if e["kind"] == "helper_read" and e["path"].startswith(directory))
                self.assertEqual(sum(recorded.values()), count)
                self.assertEqual(bound, recorded)
                self.assertEqual({reason for path, reason in plan["unreplayable"].items()
                                  if path.startswith(directory)}, {"documentation"})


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

    def test_a_positive_case_without_its_own_rule_is_listed_as_not_compared(self):
        def observed(state):
            return {"results": {"case": result("rule", completeness={"verified": {"rule": state}})}}

        proven, unproven = observed(["evaluated", ""]), observed(["not-evaluated", "unproven: users"])
        for case, tree, gaps in (("positive", unproven, {"own rule": "unproven: users"}), ("positive", proven, {}),
                                 ("not-evaluated", unproven, {})):
            with self.subTest(case=case, gaps=gaps):
                plan = {"files": ["case"], "unreplayable": {}, "family": "cs", "inputs": [
                    {"id": "case", "kind": "auditor_rule", "family": "cs", "os": "cisco_ios", "files": ["case"],
                     "rule": "rule", "case": case}]}
                compared = ft_replay.compare(plan, tree, tree, [])
                self.assertEqual((compared["inputs"][0]["status"], compared["inputs"][0]["not_compared"]),
                                 ("match", gaps))
                line = "- `case` (auditor_rule): own rule (unproven: users)\n"
                self.assertEqual(line in ft_replay.report(compared, plan), bool(gaps))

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
        size = aspects["masking"]["masked_bytes"]
        self.assertEqual([aspects["completeness"][key] for key in ft_replay.PAGE_LENGTHS], [size, size])
        self.assertEqual(aspects["masking"]["content_sha256"], aspects["masking"]["masked_sha256"])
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


RULE_CASES = "components/netops-auditor/tests/fixtures/rules/"
LINKS = SCENARIOS + "linux_ubuntu_24.04.5.json#0/ip -brief link"
LINUX_RULE = RULE_CASES + "linux.mgmt.ssh-max-auth-tries/positive.conf"
SNAPSHOT = "components/netops-auditor/tests/fixtures/linux/live/debian-13.7.snapshot"
CLIENTS = ft_replay.HELPER_FIXTURES + "ruckus_wireless_inventory/show_current_active_clients_all.out"
CONFIG = ft_replay.HELPER_FIXTURES + "ruckus_wireless_network_services/show_config.out"
ZONEFLEX = ft_replay.ZONEFLEX_HELPER + "#get encryption wlan102"
RUCKUS_RULE = RULE_CASES + "ruckus.mgmt.telnet-enabled/positive.conf"
UNLEASHED_COLLECT = ft_replay.UNLEASHED_LIVE + "show_sysinfo.out#collect"
ZONEFLEX_COLLECT = ft_replay.ZONEFLEX_AUDIT + "#collect"
C9800_VERSION = ft_replay.C9800_DIR + "version.out"
CLIENTS_ALT = ft_replay.C9800_DIR + "clients_alt.out"
WHOLE_WLANS = ft_replay.ZONEFLEX_HELPER + "#wlans/get wlanlist"
WHOLE_CLIENTS = ft_replay.ZONEFLEX_HELPER + "#clients/get wlanlist"
CLI_READS = {REAL + name for name in (
    "cisco_ios/iosvl2_15.2.20200924/vlans.txt", "cisco_xe/iolxe_17.18.2/arp_table.txt",
    "cisco_nxos/nexus9300v_9.3.12/vlans.txt", "arista_eos/ceos_4.36.1F/vlans.txt",
    "juniper_junos_els/vjunosswitch_26.2R1.7/vlans.txt")}
CLI_RULES = {RULE_CASES + name + "/positive.conf" for name in (
    "cisco-ios.mgmt.telnet-enabled", "cisco-nxos.mgmt.telnet-enabled", "arista-eos.mgmt.telnet-enabled",
    "juniper-junos.aaa.default-account")}
XE_READ, = [key for key in CLI_READS if "/cisco_xe/" in key]
# A finding that needs the intent and a proven section
PROVEN_RULE = RULE_CASES + "cisco-nxos.l2.default-vlan/positive.conf"
# The case has no `show snmp user` answer, so its own rule stays not evaluated.
UNPROVEN_RULE = RULE_CASES + "cisco-ios.snmp.v3-auth-priv/positive.conf"
# The fixed selection of the worker test: the inputs of MUTATIONS, one more of every other source and one capture per
# family that no query of the catalogue asks for. All inputs of all families are replayed by `ft_replay.py run` in the
# release run.
SELECTED = {
    LINKS, LINUX_RULE, SNAPSHOT, ft_replay.HELPER_FIXTURES + "real/linux_history_20261127/routes.out",
    CLIENTS, CONFIG, ZONEFLEX, WHOLE_WLANS, WHOLE_CLIENTS, RUCKUS_RULE, UNLEASHED_COLLECT, ZONEFLEX_COLLECT,
    ft_replay.ZONEFLEX_SECURITY + "#shapes/wpa2-psk/get encryption wlan1", *CLI_READS, *CLI_RULES, PROVEN_RULE}
UNREPLAYABLE = {ft_replay.HELPER_FIXTURES + "real/linux-route-attributes/nexthops.txt",
                ft_replay.HELPER_FIXTURES + "ruckus_wireless_inventory/ap_mac_uppercase.out"}
# The Wi-Fi parsers of the Catalyst 9800 reads: {parser: ((source line, changed line), captures it reads)}
C9800_PARSERS = {
    "aps": ((r'(?P<state>Not Registered|\S+)(?:\s+(?P<ip>\S+)', r'(?P<status>Not Registered|\S+)(?:\s+(?P<ip>\S+)'),
            ["aps"]),
    "aps, extended": ((r'r"(?P<state>Not Registered|\S+)"', r'r"(?P<status>Not Registered|\S+)"'), ["aps_extended"]),
    "ap_joins": ((r"(?P<state>Not Joined|Joined)", r"(?P<status>Not Joined|Joined)"),
                 ["ap_joins", "ap_joins_not_joined"]),
    "clients": (("mac=colon_mac(mac), ap_name=ap,", "mac=colon_mac(mac), ap_name=None,"),
                ["clients", "clients_exclusions", "clients_paired"]),
    "client_detail": (('"AP slot": "slot"', '"AP slot": "radio"'), ["client_detail", "client_detail_rf"]),
    "client_stats, client_deletes": (("name=name.rstrip(), count=int(count)", "name=name.rstrip(), count=-1"),
                                     ["client_stats", "client_deletes"]),
    "radio_24": ((r"(?P<oper_state>\S+)\s+(?P<width>", r"(?P<state>\S+)\s+(?P<width>"),
                 ["radio_24", "radio_5_extended"]),
    "radio_5": ((r"(?P<tx_power>\d+\([ *]\))", r"(?P<power>\d+\([ *]\))"), ["radio_5"]),
    "ap_load": (('"utilization_percent": int(usage)', '"utilization_percent": None'), ["ap_load"]),
    "wlans": ((r"(?P<status>UP|DOWN)", r"(?P<state>UP|DOWN)"), ["wlans"]),
    "ap_tags": ((r"(?P<misconfigured>Yes|No)", r"(?P<configured>Yes|No)"), ["ap_tags"]),
    "ap_tag_detail": (('central_switching=switching == "ENABLED"', 'central_switching=switching != "ENABLED"'),
                      ["ap_tag_detail"]),
    "policy_profiles": (('{"profile": profile, "status": status}', '{"profile": profile, "status": None}'),
                        ["policy_profiles"]),
    "exclusions": (('"reason": reason, "remaining', '"reason": None, "remaining'),
                   ["exclusions"]),
    "rogue_aps": ((r"(?P<band>2\.4|5|6)", r"(?P<ghz>2\.4|5|6)"), ["rogue_aps"]),
    "redundancy": (("slot=int(slot[1]), version=image[1]", "slot=int(slot[1]), version=None"), ["redundancy"]),
    "chassis_rmi": ((r"(?P<hardware_version>\S+)", r"(?P<version>\S+)"), ["chassis_rmi"]),
}
# Mutations of the product: {kind: ([(source line, changed line)], {input: aspect that must differ})}. The line is
# looked up in the whole tree, so moving the code to another module does not break the test.
MUTATIONS = {
    "parser": ([
        ("tables.record('interface', name=name(parts[0]), oper_status=_state(parts[1]),",
         "tables.record('interface', name=name(parts[0]), oper_status=None,"),
        ('"Signal": ("signal", _r_int)', '"Signal": ("signal", _r_text)'),
        ('"service_enabled": status.lower() == "up"', '"service_enabled": status.lower() != "up"'),
        ('Software, Version[ \\t]+(\\S+)" ) if xe else None', 'Software, Version[ \\t]+(\\S+)" ) if not xe else None'),
        ("record('vlan', vlan_id=int(m[1]), name=m[2], ports=port_list(m[4] or ''))",
         "record('vlan', vlan_id=int(m[1]), name=None, ports=port_list(m[4] or ''))"),
        ("ip=address, mac=normalize_mac(fields[1]) if known else None, interface=interface, vrf=vrf[0],",
         "ip=address, mac=None, interface=interface, vrf=vrf[0],"),
        ("record('vlan', name=m[2], vlan_id=int(m[3]) if m[3].isdigit() else None, ports=port_list(m[4]))",
         "record('vlan', name=m[2], vlan_id=None, ports=port_list(m[4]))"),
    ], {LINKS: "parser", CLIENTS: "parser", ZONEFLEX: "parser", C9800_VERSION: "parser",
        **dict.fromkeys(CLI_READS, "parser")}),
    # Every Catalyst 9800 Wi-Fi parser; `show version` has its mutation above, because it stops all these reads.
    "c9800": ([change for change, _ in C9800_PARSERS.values()],
              {ft_replay.C9800_DIR + name + ".out": "parser" for _, names in C9800_PARSERS.values() for name in names}),
    "masking": ([
        ("    return chain.redact_response(_layers(), text, secrets)", "    return text"),
        ('return match[1] + "<REDACTED>" if _secret_line_value(match) is not None else match[0]', "return match[0]"),
        ('return match[1] + "<REDACTED>" + match[3]', "return match[0]"),
    ], {LINKS: "masking", CONFIG: "masking", ZONEFLEX: "masking", C9800_VERSION: "masking",
        **dict.fromkeys(CLI_READS, "masking")}),
    # Only the first WLAN of the list: a session with a single captured WLAN (ZONEFLEX) cannot show it.
    "first WLAN": ([("return list(items.values())[:cli.MAX_WLANS]", "return list(items.values())[:1]")],
                   {WHOLE_WLANS: "parser", WHOLE_CLIENTS: "parser"}),
    # One length in the strict view, which no audit event repeats: nothing but the length itself differs.
    "length": ([('def _page(stored: _View, page: dict, source: str) -> dict[str, Any]:\n',
                 'def _page(stored: _View, page: dict, source: str) -> dict[str, Any]:\n'
                 '    page = {**page, "returned_bytes": page["returned_bytes"] + 1}\n')],
               {CONFIG: "completeness"}),
    "rule": ([
        ("MAX_AUTH_TRIES = 4\n", "MAX_AUTH_TRIES = 6\n"),
        ('lambda f, p: _expected(f, "telnet", False)', 'lambda f, p: _expected(f, "telnet", True)'),
        ('"VTY transport") and "telnet" in modes:', '"VTY transport") and "telnet" not in modes:'),
        ('"feature", "telnet"), state="enabled"),) if enabled else ()',
         '"feature", "telnet"), state="enabled"),) if not enabled else ()'),
        ('yield _hit(section, scope, "telnet-listener-enabled", shutdown)', "pass"),
        ('if mode in ("deny", "deny-password") or', 'if mode in ("allow", "deny-password") or'),
    ], {LINUX_RULE: "audit", SNAPSHOT: "audit", RUCKUS_RULE: "audit", UNLEASHED_COLLECT: "audit",
        ZONEFLEX_COLLECT: "audit",
        # Every case is audited under all rules of its platform, so the NX-OS change shows in both NX-OS cases.
        **dict.fromkeys(CLI_RULES | {PROVEN_RULE}, "audit")}),
    # A refused identity of IOS XE: the read path stops before the query in both modes.
    "identity": ([('if not (xe if profile == "cisco_xe" else', 'if not (not xe if profile == "cisco_xe" else')],
                 {XE_READ: "state"}),
    # The name of the section that a rule requires; the previous file audit does not show it.
    "section": ([
        ('(row and row.mode != "set" or a.full("interface")):\n            vlan = 1\n        if mode == "access"',
         '(row and row.mode != "set" or a.full("interfaces")):\n            vlan = 1\n        if mode == "access"'),
        ('ios.full("snmp"), "SNMP community visibility"', 'ios.full("snmp-server"), "SNMP community visibility"'),
        ('        if _verified(context, "ntp"):', '        if _verified(context, "ntp server"):'),
        ('    return Result(_reason(tree, context, "snmp"))', '    return Result(_reason(tree, context, "snmp v3"))'),
    ], {PROVEN_RULE: "completeness", **dict.fromkeys(
        (key for key in CLI_RULES if "/cisco-nxos." not in key), "completeness")}),
}


def mutated_tree(target, changes):
    """The product sources of this tree with every changed line found exactly once."""
    for source in ft_replay.SOURCE_ROOTS:
        shutil.copytree(REPO / source, Path(target, source), ignore=shutil.ignore_patterns("__pycache__"))
    texts = {path: path.read_text(encoding="utf-8") for path in Path(target).rglob("*.py")}
    for old, new in changes:
        found = [path for path, text in texts.items() if old in text]
        if len(found) != 1 or texts[found[0]].count(old) != 1:
            raise AssertionError("%r is in %d files" % (old, len(found)))
        texts[found[0]] = texts[found[0]].replace(old, new)
        found[0].write_text(texts[found[0]], encoding="utf-8")


class DeviceWorkerTest(unittest.TestCase):
    """Linux, Ruckus, Cisco, Arista and Juniper through the product: the same tree matches, a mutated tree does not."""

    @classmethod
    def setUpClass(cls):
        missing = product_missing()
        if missing:
            raise unittest.SkipTest("product dependencies are not installed: " + missing)
        everything = {entry["id"]: entry for plan in device_plans().values() for entry in plan["inputs"]}
        cls.c9800 = {key for key in everything if key.startswith(ft_replay.C9800_DIR)}
        cls.plans = {"baseline": SELECTED | UNREPLAYABLE | cls.c9800 | {UNPROVEN_RULE},
                     "again": SELECTED | UNREPLAYABLE | {UNPROVEN_RULE}, "section": CLI_RULES | {PROVEN_RULE},
                     "identity": {XE_READ},
                     "parser": MUTATIONS["parser"][1], "masking": MUTATIONS["masking"][1],
                     "c9800": cls.c9800, "first WLAN": {WHOLE_WLANS, WHOLE_CLIENTS, ZONEFLEX},
                     "length": {CONFIG, LINKS}, "rule": SELECTED}
        cls.plans = {name: cls.part(everything, keys) for name, keys in cls.plans.items()}
        cls.work = tempfile.mkdtemp(prefix="ft-replay-devices-")
        cls.addClassCleanup(shutil.rmtree, cls.work, ignore_errors=True)
        Path(cls.work, "state/helper").mkdir(parents=True, mode=0o700)
        # All replays at once: the ZoneFlex sessions mostly wait, so one after another they would dominate the test.
        with ThreadPoolExecutor(len(cls.plans) + 1) as pool:
            command = pool.submit(cls.run_command)
            cls.texts = dict(zip(cls.plans, pool.map(cls.replay, cls.plans)))
            cls.done = command.result()
        cls.observed = {name: json.loads(text) for name, text in cls.texts.items()}
        cls.baseline = cls.observed["baseline"]

    @staticmethod
    def part(entries, keys):
        return {"files": [], "unreplayable": {}, "inputs": [entries[key] for key in sorted(keys)]}

    @classmethod
    def replay(cls, name):
        tree, out = REPO, Path(cls.work, name + ".json")
        if name in MUTATIONS:
            tree = Path(cls.work, name)
            mutated_tree(tree, MUTATIONS[name][0])
        code = ft_replay.run_workers(sys.executable, tree, cls.plans[name], REPO, out, str(Path(cls.work, "state")),
                                     2 if name in ("baseline", "again", "rule") else 1)
        if code:
            raise AssertionError("worker %s: rc %d" % (name, code))
        return out.read_text()

    @classmethod
    def run_command(cls):
        # The tree against itself: any reviewed pair will do, so not the current one (test_api_change_source watches it).
        return subprocess.run(
            [sys.executable, "-B", str(TOOL), "--family", "c9800", "run", "--old", str(REPO), "--new", str(REPO),
             "--pair", "1.0.24", "1.0.25", "--out", str(Path(cls.work, "run"))], capture_output=True, text=True)

    def test_a_tree_against_itself_has_no_difference_and_no_incomplete_input(self):
        """The fixed selection of the families without the Catalyst 9800 captures; the whole families run in the
        release run."""
        rows = ft_replay.compare(self.plans["again"], self.baseline, self.observed["again"], [])["inputs"]
        self.assertEqual({row["id"]: row["status"] for row in rows},
                         {**dict.fromkeys(SELECTED | {UNPROVEN_RULE}, "match"),
                          **dict.fromkeys(UNREPLAYABLE, "unreplayable")})
        self.assertEqual({row["id"]: row["not_compared"]["own rule"] for row in rows
                          if "own rule" in row["not_compared"]},
                         {UNPROVEN_RULE: "unproven: show snmp user visibility"})

    def test_the_run_command_replays_every_c9800_capture(self):
        self.assertEqual(self.done.returncode, 0, self.done.stdout[-3000:] + self.done.stderr[-3000:])
        summary = json.loads(Path(self.work, "run/replay-result.json").read_text())["summary"]
        self.assertEqual({k: v for k, v in summary.items() if v}, {"match": 24})

    def test_every_c9800_wifi_query_has_a_capture(self):
        catalogue = (REPO / "components/netops-core/src/netops_core/plugins/cs/read/query_catalog/cisco.py").read_text()
        queries = set(re.findall(r'"(c9800_\w+)": Query\(', catalogue))
        self.assertEqual(len(queries), 17)
        self.assertEqual({self.baseline["results"][key]["point"] for key in self.c9800}, queries | {"version"})
        self.assertEqual(set(MUTATIONS["c9800"][1]), self.c9800 - {C9800_VERSION})
        for key in self.c9800:
            pages = self.baseline["results"][key]["aspects"]["state"]["read_capture"]
            self.assertEqual([pages[mode]["ok"] for mode in ("standard", "strict")], [True, True], key)

    def test_mutations_of_parser_masking_and_rule_fall_in_every_family(self):
        for kind, (_, expected) in MUTATIONS.items():
            compared, _, rc = ft_replay.write_compare(self.plans[kind], self.baseline, self.observed[kind], [],
                                                      Path(self.work, "compared", kind))
            rows = {row["id"]: row for row in compared["inputs"]}
            self.assertEqual(rc, 1, kind)
            for key, aspect in expected.items():
                with self.subTest(mutation=kind, input=key):
                    self.assertEqual(rows[key]["status"], "undeclared", rows[key])
                    self.assertIn(aspect, {item["aspect"] for item in rows[key]["details"]})
            self.assertEqual({key for key, row in rows.items() if row["status"] != "match"}, set(expected), kind)
            if kind == "length":
                self.assertEqual([item["aspect"] for item in rows[CONFIG]["details"]], ["completeness"])
            if kind == "section":  # nothing else shows the changed name
                self.assertEqual({key: [item["aspect"] for item in rows[key]["details"]] for key in expected},
                                 dict.fromkeys(expected, ["completeness"]))

    def test_cli_rule_cases_use_their_intent_and_a_proven_snapshot(self):
        results = self.baseline["results"]
        for key in CLI_RULES:
            audit = results[key]["aspects"]["audit"]
            for hits in (audit["findings"], audit["verified"]):
                self.assertIn(results[key]["point"], {hit["rule"] for hit in hits}, key)
        proven = results[PROVEN_RULE]["aspects"]
        found = {name: results[PROVEN_RULE]["point"] in {hit["rule"] for hit in proven["audit"][name]}
                 for name in ("findings", "verified")}
        self.assertEqual(found, {"findings": False, "verified": True})
        self.assertEqual([proven["completeness"][name][results[PROVEN_RULE]["point"]][0]
                          for name in ("states", "verified")], ["not-evaluated", "evaluated"])

    def test_a_verified_snapshot_records_the_sections_each_rule_depends_on(self):
        for key, rule, sections in (
                (PROVEN_RULE, "cisco-nxos.l2.default-vlan", {"interface", "global"}),
                (RULE_CASES + "cisco-ios.mgmt.telnet-enabled/positive.conf", "cisco-ios.snmp.v1v2c-community",
                 {"snmp"})):
            needs = self.baseline["results"][key]["aspects"]["completeness"]["sections"]
            self.assertEqual({section for section, rules in needs.items() if rule in rules}, sections, key)

    @staticmethod
    def read_gaps(entry, aspects):
        """What keeps a captured read from counting as read: no identity, an unanswered command, a mode not ok."""
        gaps = [] if entry["identity"] or entry.get("identity_keys") else ["no identity"]
        answered = {entry["command"], ft_replay.version_command(entry["profile"])}
        gaps += sorted(set(aspects["command"]["read_capture"]["sent"]) - answered)
        state = aspects["state"]["read_capture"]
        return gaps + [mode for mode in ("standard", "strict") if state[mode]["ok"] is not True]

    def test_cli_reads_pass_the_identity_and_succeed_in_both_modes(self):
        entries = {entry["id"]: entry for entry in self.plans["baseline"]["inputs"]}
        for key in sorted(CLI_READS):  # one of each system, without an exception
            with self.subTest(input=key):
                aspects = self.baseline["results"][key]["aspects"]
                self.assertEqual(self.read_gaps(entries[key], aspects), [])
                self.assertEqual(set(aspects["command"]["read_capture"]["sent"]),
                                 {entries[key]["command"], ft_replay.version_command(entries[key]["profile"])})
        # A refused identity is not a successful read.
        self.assertEqual(self.read_gaps(entries[XE_READ], self.observed["identity"]["results"][XE_READ]["aspects"]),
                         ["standard", "strict"])

    def test_the_whole_wlan_list_is_read_in_one_session(self):
        audit = json.loads((REPO / ft_replay.ZONEFLEX_AUDIT).read_text())
        wlans = re.findall(r"\sAP\s+(wlan\d+)\s", audit["get wlanlist"])
        self.assertEqual(len(wlans), 18)
        for key, command, count in ((WHOLE_WLANS, "get encryption %s", 18),
                                    (WHOLE_CLIENTS, "get station %s list all", 4)):
            aspects = self.baseline["results"][key]["aspects"]
            asked = [name for name in wlans if command % name in aspects["command"]["sent"]]
            self.assertEqual((len(asked), aspects["command"]["unanswered"]), (count, []), key)
            for mode in ("standard", "strict"):
                self.assertTrue(aspects["state"][mode]["ok"], key)
                self.assertTrue(aspects["completeness"][mode]["complete"], key)

    def test_canaries_and_live_collections(self):
        results = self.baseline["results"]
        self.assertNotIn("synthetic-canary", self.texts["baseline"])
        self.assertNotIn("FAKE-SECRET", self.texts["baseline"])
        for key in (CONFIG, LINKS, *sorted(CLI_READS), *sorted(self.c9800)):
            masking = results[key]["aspects"]["masking"]
            for name in ("read_capture", "read_probe"):
                self.assertEqual([masking[name][mode]["secret"] for mode in ("standard", "strict")], [False] * 2, key)
        aspects = results[UNLEASHED_COLLECT]["aspects"]
        self.assertEqual(aspects["command"]["sent"], ["enable", *ft_replay.UNLEASHED_COMMANDS])
        self.assertEqual((aspects["state"]["exit"], aspects["command"]["unanswered"]), (0, []))
        self.assertEqual(aspects["parser"]["collection"]["version"], "200.15.6.212.27")


if __name__ == "__main__":
    unittest.main(verbosity=2)
