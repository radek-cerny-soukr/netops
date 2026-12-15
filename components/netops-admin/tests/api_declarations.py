"""Comparison of the release API declarations (release/acceptance/api-changes-*.json) with the source.

The comparison is mandatory: a missing declaration directory, a missing declaration, an empty tool list or a
changed value fails. It never returns early. Key order of the JSON objects is not significant.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ACCEPTANCE = ROOT / "release" / "acceptance"


def release(path):
    return tuple(int(part) for part in json.loads(path.read_text())["to"].split("."))


def declarations(acceptance=ACCEPTANCE):
    files = sorted(Path(acceptance).glob("api-changes-*.json"), key=release)
    assert files, "no api-changes declaration under %s" % acceptance
    return [json.loads(path.read_text()) for path in files]


def latest_description_digests(acceptance=ACCEPTANCE):
    """The most recent declared description digest of each tool; a later release may declare a newer text."""
    latest = {}
    for document in declarations(acceptance):
        for item in document["changes"]:
            if "/description" in item.get("changed_keys", {}):
                latest[item["tool"]] = item["changed_keys"]["/description"]["sha256"]
    return latest


def check_tool_descriptions(actual, tools, acceptance=ACCEPTANCE):
    """actual: tool name -> description of the source. Every tool must be declared and published, digest equal."""
    assert tools, "no tool to compare"
    latest = latest_description_digests(acceptance)
    for name in tools:
        assert name in latest, "%s has no declared description" % name
        assert name in actual, "%s is not published" % name
        digest = hashlib.sha256(json.dumps(actual[name], ensure_ascii=False).encode()).hexdigest()
        assert digest == latest[name], "%s description differs from its declaration" % name


def check_declared_description_change(name, tools, acceptance=ACCEPTANCE, key="/description"):
    """The one named declaration file must itself declare the change of every tool, not only a later release."""
    path = Path(acceptance) / name
    assert path.is_file(), "declaration %s is missing" % name
    assert tools, "no tool to compare"
    declared = {item["tool"] for item in json.loads(path.read_text())["changes"]
                if key in item.get("changed_keys", {})}
    for tool in tools:
        assert tool in declared, "%s does not declare the %s change of %s" % (name, key, tool)


def profile_operations(profile):
    """Operations of an Admin profile with the literal value of each attribute a create must carry."""
    operations = {}
    for op in profile.ops:
        operations[op] = {}
        if op == "create":
            for name, attribute in profile.attributes.items():
                if attribute.required_on_create:
                    literal = attribute.pattern.pattern if attribute.pattern is not None else ""
                    assert literal.startswith("^") and literal.endswith("$") and literal[1:-1].isalnum(), (name, literal)
                    operations[op][name] = literal[1:-1]
    return operations


def latest_profile_entry(name, acceptance=ACCEPTANCE):
    entries = [document["admin_profiles"][name] for document in declarations(acceptance)
               if name in document.get("admin_profiles", {})]
    assert entries, "%s is not declared" % name
    return entries[-1]


def check_profile_declaration(entry, profile, expected_tools, published_tools):
    """Names and values of the operations and the exact tool list; the tools must all be published."""
    assert entry["operations"] == profile_operations(profile), "operations differ from the profile"
    assert expected_tools, "no expected tool"
    assert sorted(entry["tools"]) == sorted(expected_tools), "declared tools differ from the expected ones"
    assert set(entry["tools"]) <= set(published_tools), "a declared tool is not published"
