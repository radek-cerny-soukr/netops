"""Disclosure compatibility gate for the previous release and the candidate."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "release/acceptance"))
import verify_state as verify

PROBE = Path(__file__).with_name("upgrade_disclosure_probe.py")
HELPER = Path("components/netops-helper/tests")
PREVIOUS = os.environ.get("NETOPS_DISCLOSURE_PREVIOUS_TREE")
VERSIONS = {"FROM_VERSION": "1.0.19", "TO_VERSION": "1.0.20"}
DECLARATION = ROOT / "release/acceptance/api-changes-1.0.19-1.0.20.json"
PROFILES = ("cisco_ios", "arista_eos")
DECODER = json.JSONDecoder()
SPACE = re.compile(r"[ \r\n\t]*")


def without_fields(raw, paths):
    """Remove JSON object members while preserving the original bytes of surviving members."""
    opening = SPACE.match(raw).end()
    if not paths or raw[opening:opening + 1] != "{":
        return raw
    start = opening + 1
    members = []
    while raw[SPACE.match(raw, start).end()] != "}":
        key, end_key = DECODER.raw_decode(raw, SPACE.match(raw, start).end())
        colon = SPACE.match(raw, end_key).end()
        value = SPACE.match(raw, colon + 1).end()
        _, end_value = DECODER.raw_decode(raw, value)
        delimiter = SPACE.match(raw, end_value).end()
        pointer = "/" + key.replace("~", "~0").replace("/", "~1")
        if pointer not in paths:
            nested = {path[len(pointer):] for path in paths if path.startswith(pointer + "/")}
            members.append(raw[start:value] + without_fields(raw[value:end_value], nested) + raw[end_value:delimiter])
        if raw[delimiter] == "}":
            start = delimiter
            break
        start = delimiter + 1
    return raw[:opening + 1] + ",".join(members) + raw[start:]


def standard_bytes(reply, additions):
    """Keep the returned MCP content, including its original rendered device text."""
    result = dict(reply)
    structured = result["structuredContent"]
    paths = {"/security_modes", *additions}
    encoded = json.dumps(structured, ensure_ascii=False, separators=(",", ":"))
    result["structuredContent"] = json.loads(without_fields(encoded, paths))
    content = []
    for block in result["content"]:
        if block.get("type") == "text":
            try:
                is_structured = json.loads(block["text"]) == structured
            except ValueError:
                is_structured = False
            if is_structured:
                block = {**block, "text": without_fields(block["text"], paths)}
        content.append(block)
    result["content"] = content
    return json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()


def response_additions(tool, before, after, declarations, successful=None):
    payload = {"isError": after["isError"], "content": after["structuredContent"]}
    previous = {"isError": before["isError"], "content": before["structuredContent"]}
    observed = set(verify.pointer_diff(previous, payload)["added_keys"])
    allowed = {}
    for entry in declarations:
        if (entry["kind"], entry["tool"]) == ("response", tool):
            allowed.update(entry.get("added_keys", {}))
    for pointer in observed & allowed.keys():
        if not pointer.startswith("/content/") or not verify.expectation_ok(allowed[pointer], verify.value_at(payload, pointer)):
            raise AssertionError(f"{tool}: declaration does not match the added member {pointer}")
    shared = ()
    if successful and after["isError"] is False and tool in successful["tools"]:
        shared = ("/content" + pointer for pointer in successful["added_keys"])
    return {pointer.removeprefix("/content") for pointer in observed.intersection((*allowed, *shared))}


class StandardComparison(unittest.TestCase):
    @staticmethod
    def reply(text):
        return {"structuredContent": json.loads(text), "content": [{"type": "text", "text": text}], "isError": False}

    def test_strips_only_mode_and_declared_additions(self):
        original = self.reply('{ "result": {"output":"a\\nb"}, "count":1}')
        updated = self.reply('{ "result": {"output":"a\\nb","new":true}, "count":1,"security_modes":{}}')
        declarations = [{"kind": "response", "tool": "config_read", "added_keys": {
            "/content/result/new": {"sha256": verify.fingerprint(True), "value": True},
        }}]
        additions = response_additions("config_read", original, updated, declarations)
        self.assertEqual(standard_bytes(original, set()), standard_bytes(updated, additions))
        self.assertNotEqual(standard_bytes(original, set()), standard_bytes(updated, set()))
        damaged = self.reply(updated["content"][0]["text"].replace('"new":true', '"new":false'))
        with self.assertRaisesRegex(AssertionError, "added member"):
            response_additions("config_read", original, damaged, declarations)

    def test_preserves_rendered_bytes_and_existing_fields(self):
        original = self.reply('{"output":"a\\nb","count":1}')
        for change in ('{"output": "a\\nb","count":1,"security_modes":{}}',
                       '{"output":"a\\nb","count":1.0,"security_modes":{}}',
                       '{"output":"a\\r\\nb","count":1,"security_modes":{}}'):
            with self.subTest(change=change):
                self.assertNotEqual(standard_bytes(original, set()), standard_bytes(self.reply(change), set()))

    def test_shared_additions_require_a_declared_tool_and_success(self):
        before = self.reply('{"output":"configuration"}')
        after = self.reply('{"output":"configuration","strict_layer":null,"unexpected":true}')
        shared = {"tools": ["config_read"], "added_keys": ["/strict_layer"]}
        self.assertEqual(response_additions("config_read", before, after, [], shared), {"/strict_layer"})
        self.assertEqual(response_additions("config_diff", before, after, [], shared), set())
        self.assertEqual(response_additions("config_read", before, {**after, "isError": True}, [], shared), set())


class UpgradeDisclosure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.previous = Path(PREVIOUS).resolve()
        if cls.previous == ROOT or not (cls.previous / "src/netops/__init__.py").is_file():
            raise ValueError("NETOPS_DISCLOSURE_PREVIOUS_TREE must point to a separate NetOps 1.0.19 source tree")
        cls.declarations, problems, info = verify.load_api_changes(DECLARATION, VERSIONS)
        if info is None or problems:
            raise ValueError(f"invalid disclosure API declaration: {problems or 'file missing'}")
        cls.successful = info.get(verify.SUCCESSFUL_RESPONSES)
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.reference = {}
        for platform in PROFILES:
            folder = cls.work / platform / "old"
            approved = cls.probe(cls.previous, folder, "seed", platform)
            reference = folder.parent / "reference"
            shutil.copytree(folder / "state", reference / "state")
            replies = cls.probe(cls.previous, reference, "reference", platform)
            cls.reference[platform] = {"approved_id": approved, "replies": replies}

    @staticmethod
    def probe(tree, folder, step, platform):
        folder.mkdir(parents=True, exist_ok=True)
        state = folder / "state"
        sources = [tree / "src", *(tree / "components" / f"netops-{role}" / "src"
                                  for role in ("core", "helper", "auditor", "admin")), tree / HELPER]
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(map(str, sources)),
                   NETOPS_STATE_DIR=str(state), NETOPS_RUNTIME_DIR=str(folder / "run"),
                   NETOPS_INVENTORY_PATH=str(state / "helper/inventory.json"),
                   NETOPS_HELPER_AUDIT_PATH=str(state / "helper/operations.jsonl"),
                   NETOPS_CONFIG_BASELINE_DIR=str(state / "helper/baselines"),
                   NETOPS_SERVER_NAME="disclosure-upgrade.example.invalid")
        process = subprocess.run([sys.executable, "-B", str(PROBE), step, platform, str(ROOT / HELPER / "fixtures/real")],
                                 cwd=tree, env=env, capture_output=True, text=True, timeout=60)
        if process.returncode:
            raise AssertionError(f"{platform} {step}: {process.stderr}")
        return json.loads(process.stdout)

    def candidate(self, platform, step):
        old = self.work / platform / "old/state"
        folder = old.parent.parent / step
        shutil.copytree(old, folder / "state")
        return old, folder

    def unchanged_state(self, old, folder):
        saved = list((old / "helper/baselines").glob("*.json"))
        self.assertEqual(len(saved), 1)
        for path in [old / "helper/inventory.json", old / "helper/vault.json", *saved]:
            relative = path.relative_to(old)
            self.assertTrue(path.read_bytes() == (folder / "state" / relative).read_bytes(), str(relative))

    def result(self, reply, call):
        self.assertIs(reply.get("isError"), False, call)
        data = reply["structuredContent"]
        self.assertIs(data.get("ok"), True, (call, data.get("error_code")))
        return data

    def baseline_diff(self, responses, platform):
        for label in ("unchanged", "changed"):
            read = self.result(responses[f"read_{label}"], f"read_{label}")
            self.assertTrue(f"diff_{label}" in responses, f"read_{label} returned no snapshot")
            diff = self.result(responses[f"diff_{label}"], f"diff_{label}")
            approved = self.reference[platform]["approved_id"]
            self.assertNotEqual(read["snapshot_id"], approved)
            self.assertEqual(diff["baseline_snapshot"], approved)
            self.assertIs(diff["identical"], label == "unchanged")
            if label == "unchanged":
                self.assertFalse(diff["untrusted_device_output"], "unchanged baseline returned a diff")
            else:
                self.assertTrue("-hostname host01\n+hostname host02\n" in diff["untrusted_device_output"],
                                "baseline diff does not show the replayed hostname change")

    def test_upgrade_without_reenrollment(self):
        for platform in PROFILES:
            with self.subTest(platform=platform):
                old, folder = self.candidate(platform, "upgrade")
                result = self.probe(ROOT, folder, "upgrade", platform)
                self.unchanged_state(old, folder)
                self.assertEqual(result["state_version"], VERSIONS["TO_VERSION"])
                self.assertEqual(result["startup"].get("upgraded_from"), VERSIONS["FROM_VERSION"])

    def test_default_strict_diffs_the_previous_baseline(self):
        for platform in PROFILES:
            with self.subTest(platform=platform):
                old, folder = self.candidate(platform, "strict")
                responses = self.probe(ROOT, folder, "strict", platform)
                self.unchanged_state(old, folder)
                for name, response in responses.items():
                    with self.subTest(call=name):
                        modes = response["structuredContent"]["security_modes"]
                        self.assertEqual(modes["disclosure"], "strict")
                read = self.result(responses["read_unchanged"], "read_unchanged")
                self.assertEqual(read["strict_coverage"], "allowlist")
                self.baseline_diff(responses, platform)
                for label in ("unchanged", "changed"):
                    diff = self.result(responses[f"diff_{label}"], f"diff_{label}")
                    self.assertEqual(diff["strict_layer"], read["strict_layer"])
                    self.assertEqual(diff["strict_coverage"], "allowlist")
                    self.assertNotIn("fixture-room", standard_bytes(responses[f"diff_{label}"], set()).decode())
                original = self.reference[platform]["replies"]["read_unchanged"]["structuredContent"]
                self.assertTrue(read["untrusted_device_output"] != original["untrusted_device_output"],
                                "strict read preserved the full standard output")

    def test_standard_responses_match_previous_release(self):
        for platform in PROFILES:
            with self.subTest(platform=platform):
                old, folder = self.candidate(platform, "standard")
                responses = self.probe(ROOT, folder, "standard", platform)
                self.unchanged_state(old, folder)
                self.baseline_diff(responses, platform)
                self.assertIn("snmp-server location fixture-room",
                              responses["diff_changed"]["structuredContent"]["untrusted_device_output"])
                previous = self.reference[platform]["replies"]
                self.baseline_diff(previous, platform)
                self.assertEqual(set(responses), set(previous))
                for name, response in responses.items():
                    with self.subTest(call=name):
                        tool = {"read": "config_read", "diff": "config_diff", "ssh": "ssh_read"}[name.split("_")[0]]
                        self.assertIs(previous[name].get("isError"), False, name)
                        modes = response["structuredContent"]["security_modes"]
                        self.assertEqual(modes["disclosure"], "standard")
                        additions = response_additions(tool, previous[name], response, self.declarations, self.successful)
                        expected = standard_bytes(previous[name], set())
                        observed = standard_bytes(response, additions)
                        if expected != observed:
                            pointers = verify.pointer_diff(json.loads(expected), json.loads(observed))
                            self.fail(f"{name} bytes differ from 1.0.19 ({pointers})")

    def test_clearing_disclosure_allows_previous_mode_loader(self):
        platform = "cisco_ios"
        old, folder = self.candidate(platform, "downgrade")
        before = self.probe(self.previous, old.parent, "show", platform)
        self.probe(ROOT, folder, "set-axes", platform)
        self.assertIn("config_error", self.probe(self.previous, folder, "show", platform))
        self.probe(ROOT, folder, "clear-axes", platform)
        restored = self.probe(self.previous, folder, "show", platform)
        self.assertNotIn("config_error", restored)
        for key in ("admin_gate", "admin_gate_source", "devices", "admin_gate_accept"):
            self.assertEqual(restored[key], before[key], key)
        self.unchanged_state(old, folder)


def load_tests(loader, _tests, _pattern):
    suite = loader.loadTestsFromTestCase(StandardComparison)
    if PREVIOUS is not None:
        suite.addTests(loader.loadTestsFromTestCase(UpgradeDisclosure))
    return suite


if __name__ == "__main__":
    unittest.main()
