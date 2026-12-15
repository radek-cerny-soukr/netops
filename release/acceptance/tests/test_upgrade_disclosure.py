"""Disclosure checks for current captures and declared MCP response fields."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "release/acceptance"))
import verify_state as verify

PROBE = Path(__file__).with_name("upgrade_disclosure_probe.py")
HELPER = Path("components/netops-helper/tests")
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


class CurrentDisclosure(unittest.TestCase):
    def test_current_reads_and_baseline_diffs(self):
        sources = [ROOT / "src", *(ROOT / "components" / f"netops-{role}" / "src" for role in ("core", "helper"))]
        for platform in PROFILES:
            with self.subTest(platform=platform):
                result = subprocess.run([sys.executable, "-B", str(PROBE), platform, str(ROOT / HELPER / "fixtures/real")],
                                        env=dict(os.environ, PYTHONPATH=os.pathsep.join(map(str, sources))),
                                        capture_output=True, timeout=60, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "PASS")


if __name__ == "__main__":
    unittest.main()
