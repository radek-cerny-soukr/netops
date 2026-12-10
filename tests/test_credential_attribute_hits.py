"""Golden audit of class credential-attribute (docs/security/credential-attribute-hits.json).

Every value that the last redaction step (netops_core.credential_attributes) masks in an output fixture of Helper,
Admin, Auditor or Core is listed with its platform, file and line and the attribute name, never the value. The list
was reviewed once; a new hit (a new fixture, a changed rule) fails here until it is reviewed and the file is generated
again with ``scripts/redaction_floor_diff.py credential-hits``. A hit that disappears fails too: the class only adds
masks (docs/security/redaction-versions.md), so a lost hit is a rule that became weaker.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = ROOT / "scripts" / "redaction_floor_diff.py"
_SPEC = importlib.util.spec_from_file_location("redaction_floor_diff", _SCRIPT)
floor_diff = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(floor_diff)
GOLDEN = ROOT / "docs" / "security" / "credential-attribute-hits.json"


def _golden():
    return json.loads(GOLDEN.read_text(encoding="utf-8"))


def test_every_hit_over_all_fixtures_is_reviewed():
    document = _golden()
    assert document["schema"] == floor_diff.HITS_SCHEMA
    assert document["fields"] == ["platform", "location", "attribute"]
    current = {tuple(item) for item in floor_diff.credential_hits()}
    reviewed = {tuple(item) for item in document["hits"]}
    assert not current - reviewed, ("unreviewed credential-attribute hits", sorted(current - reviewed))
    assert not reviewed - current, ("credential-attribute hits that disappeared", sorted(reviewed - current))


def _check_hits(hits):
    from netops_core.secret_classes import credential_name
    for platform, location, attribute in hits:
        assert platform in ("fortios", "fortiadc", "junos", "other") or re.fullmatch(r"[a-z-]+", platform)
        # a JSON pointer (credential_hits: "file#/key/0:line") may hold any key text, also blanks and ':'
        assert re.fullmatch(r"(?:components|tests)/[^\s:#]+(?:#/.*)?:[0-9]+", location), location
        assert credential_name(attribute), attribute
        assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", attribute)


def test_the_audit_names_attributes_and_places_only():
    # Platform, fixture path with a line number (and a JSON pointer) and an attribute name: no value, no address.
    _check_hits(_golden()["hits"])


def test_a_hit_inside_a_json_fixture_names_its_pointer():
    # the location form that credential_hits writes for a JSON string: file#pointer:line
    _check_hits([["junos", "components/netops-helper/tests/fixtures/x/answer.json#/commands/show config: set/0:3",
                  "encrypted-password"]])
