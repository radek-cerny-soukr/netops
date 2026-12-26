"""FortiOS disclosure contracts pinned from the original Admin implementation."""
import json
from pathlib import Path
import re

import pytest

from netops_core import api
from netops_core.api import ANSWER_UNREADABLE
from netops_core.disclosure_strict import assert_projection
from netops_core.plugins.ft.disclosure import fortios_redact as plugin
from netops_core.plugins.ft.identity.fortios import parse

from ft_parity import digest
import ft_redact_service as service

FIXTURES = Path(__file__).with_name("fixtures")
# Copy of the synthetic secret_canary.conf from Auditor, with the scoped snapshot marker.
CANARY = FIXTURES / "secret_canary.conf"
HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-260929:opmode=1:vdom=1:user=example\n#netops-vdom=root\n"
BLOCK = 'config system admin\nedit "example"\nset password "synthetic"\nnext\nend\n'
DIAGNOSTIC = "Authorization: Basic synthetic\n continued\n" + BLOCK
INVALID = (BLOCK[:-5], BLOCK.split("synthetic")[0], "config system nonexistent\nend\n", b"\xff")
KEY = bytes(range(32))
CHANGE = "0123456789abcdef"
SCOPED = HEADER + """config system snmp community
edit 1
set name "synthetic"
next
end
config wireless-controller vap
edit sample
set sae-password ENC synthetic
next
end
config system api-user
edit netops-sg-0123456789ab-u
set api-key synthetic
next
edit netops-sg-0123456789ac-u
set api-key other
next
end
"""
CHANGES = {"description": [{"password": "example"}], "comment": "public"}


@pytest.fixture(scope="module")
def pinned():
    return json.loads((FIXTURES / "fortios_redact.json").read_text(encoding="utf-8"))


def refusal(error):
    return digest([error.category, error.reason_codes, error.reason_details, error.reasons])


def test_table_inventory(pinned):
    assert digest(plugin._TABLE_NAMES) == pinned["names"]
    assert digest(plugin._TABLE_NAMESPACES) == pinned["namespaces"]


@pytest.mark.parametrize("key", [None, KEY], ids=["plain", "keyed"])
def test_full_snapshot(pinned, key):
    raw = HEADER + CANARY.read_text(encoding="utf-8")
    actual = plugin.redact(raw, key, configuration=service)
    public = actual[0]
    assert digest([actual, vars(public)]) == pinned["keyed" if key else "plain"]
    assert "CANARY-SECRET-" not in public and "#netops-vdom=root" in public
    lines = []
    assert plugin.redact(public, normalized_lines=lines, configuration=service) == actual
    assert lines
    encoded = public.encode()
    assert plugin.public_bytes(encoded, configuration=service) is encoded
    assert vars(encoded.decode()) == vars(public)
    assert plugin.public_bytes(raw.encode(), configuration=service) == encoded


def test_standard_and_strict(pinned):
    standard = plugin.public_text(BLOCK, configuration=service)
    assert digest(standard) == pinned["standard"]
    assert standard.endswith("next\nend\n") and "synthetic" not in standard
    strict = assert_projection("fortios", "config", standard, meta={"firmware": ["FortiGate-60F", "7.6.8", "3744"]})
    assert strict.refused is None and "synthetic" not in strict.text


@pytest.mark.parametrize("index", range(len(INVALID)))
def test_refusals(pinned, index):
    raw = INVALID[index]
    with pytest.raises(api.SnapshotRejected) as error:
        plugin.public_bytes(raw, configuration=service)
    if raw == b"\xff":
        # recorded with unspecified_refusal, the only one here without a code of its own
        assert error.value.reason_codes == [ANSWER_UNREADABLE]
        error.value.reason_codes = ["unspecified_refusal"]
    assert refusal(error.value) == pinned["errors"][index]
    if isinstance(raw, str):
        assert digest(plugin.scrub("synthetic", raw, configuration=service)) == pinned["scrub"][index]


def test_diagnostics_and_plan(pinned):
    diagnostic = plugin.public_text(DIAGNOSTIC, configuration=service)
    assert "synthetic" not in diagnostic
    assert digest(diagnostic) == pinned["diagnostic"]
    folded = plugin.public_text("Authorization: Basic\n synthetic", configuration=service)
    assert "synthetic" not in folded
    assert digest(folded) == pinned["folded"]
    assert plugin.scrub("synthetic", DIAGNOSTIC, configuration=service) == plugin.SECRET
    assert plugin.plan_refusal({}, {}, CHANGES, configuration=service) == pinned["plan"] == ["description"]
    assert plugin.node_redacted(parse(BLOCK), configuration=service) == ["password"]
    with pytest.raises(api.Rejected) as error:
        plugin.refuse_in_plan(["password"])
    assert digest([error.value.reason_codes, error.value.reasons]) == pinned["refuse"]


def test_safeguard_and_community(pinned):
    public, marks, tags = plugin.redact(SCOPED, KEY, configuration=service)
    assert digest(plugin.own_safeguard_paths(CHANGE)) == pinned["paths"]
    assert not plugin.own_safeguard_paths("invalid")
    assert plugin.secret_digest(tags, marks, CHANGE, public.firmware) == pinned["own"]
    assert plugin.observed_digest(public, CHANGE) == pinned["own"]
    assert plugin.observed_digest(public) == pinned["all"] != pinned["own"]
    assert plugin.observed_digest(plugin.public_text(BLOCK, configuration=service)) is None
    # Pinned from Admin 1.0.23 fortios_secrets.value_tag(KEY, "name", "synthetic").
    assert plugin.community_tag(public, "1") == pinned["community"]
    assert plugin.community_tag(public, "2") is None


@pytest.mark.parametrize("firmware,mark,expected", [
    ("FGT60F 7.6.8 build3744", "enc", True),
    ("FGT60F 7.6.9 build3752", "enc", True),
    ("FGT60F 7.6.9 build3752", "plain", False),
    ("FGT60F 7.6.8 build3752", "enc", False),
])
def test_volatile(firmware, mark, expected):
    path = plugin._ConfigPath((("config", "wireless-controller vap"), ("edit", "sample")))
    assert plugin._volatile(path, "sae-password", mark, firmware) is expected


def test_known_values():
    assert plugin.known_values([None, b"", "a", b"b", bytearray(b"c")]) == ("a", "b", "c")
    with pytest.raises(UnicodeDecodeError):
        plugin.known_values([b"\xff"])
    with pytest.raises(TypeError, match="a known credential value must be text"):
        plugin.known_values([42])


@pytest.mark.parametrize("name,accepted", [
    ("0", True), ("A_.-" + "9" * 27, True), ("a" * 32, False), ("", False),
    ("-root", False), ("a/b", False), ("a b", False), ("ač", False),
])
def test_vdom_marker(name, accepted):
    public = plugin.public_text(HEADER.replace("root", name) + BLOCK, configuration=service)
    markers = [line for line in public.splitlines() if line.startswith("#netops-vdom=")]
    assert markers == (["#netops-vdom=" + name] if accepted else [])


def test_value_tag_and_vdom_syntax():
    from netops_core.plugins.ft.plan import fortios_secrets

    assert plugin._value_tag is fortios_secrets.value_tag
    assert plugin._value_tag(KEY, "password", "synthetic") == (
        "e5fbe32fb7fc2fc0e86d9dc925e68b46f5180b0334be9650ebd60bd951b2e372"
    )
    assert plugin._VDOM_MARKER == "#netops-vdom="
    assert plugin._VDOM_NAME.pattern == r"[A-Za-z0-9][A-Za-z0-9_.-]{0,30}"
    assert plugin._VDOM_NAME.flags == re.UNICODE
