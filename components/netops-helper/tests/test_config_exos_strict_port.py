"""Replay captured EXOS configuration reads against the released allowlist."""

from pathlib import Path

import pytest

from netops_core.disclosure_strict import markers, project
from netops_core.disclosure_strict.projection import split_lines
from test_config_exos_public import CONFIG, EXOSVM_VERSION, FIXTURES, VERSION, Wire, _auth, _read, _wire, env

CAPTURES = FIXTURES / "switch-config-20261118"
GOLDENS = Path(__file__).parents[2] / "netops-core/tests/fixtures/disclosure-strict/exos"


def _standard(env, capture, version, switch):
    auth = _auth(env)
    wire = _wire(env, Wire(version=version, switch=switch, config=capture))
    page = _read(auth, limit=200)
    snapshot = page["snapshot_id"]
    text, offset = [], 0
    while True:
        assert page["ok"] and page["capture_complete"]
        text.append(page["untrusted_device_output"])
        if page["next_offset"] is None:
            break
        assert type(page["next_offset"]) is int and page["next_offset"] > offset, "paging does not advance"
        offset = page["next_offset"]
        page = _read(auth, snapshot_id=snapshot, offset=offset, limit=200)
    assert wire.commands == ["show version", "show switch", "show configuration"]
    return "".join(text)


def _assert_subset(standard, strict):
    source, output = split_lines(standard), split_lines(strict.text)
    assert strict.dropped == ()
    assert len(source) == len(output) == len(strict.provenance)
    for number, (before, after, item) in enumerate(zip(source, output, strict.provenance)):
        assert item.source == (number, number + 1)
        assert before[1] == after[1]
        if item.kind == "same":
            assert before == after, f"source line {number + 1} was altered"
            assert not markers.contains_placeholder(after[0])
        else:
            assert item.kind == "marker"
            assert (after[0] == markers.EXOS_MARKER
                    or after == before and markers.is_hidden_line("exos", after[0]))


@pytest.mark.parametrize(("device", "version"), [("vm", EXOSVM_VERSION), ("x440", VERSION)])
def test_exos_strict_port_of_the_released_configuration_read(env, device, version):
    stem = f"{device}-running"
    capture = (CAPTURES / f"{stem}.out").read_bytes()
    old = (GOLDENS / f"{stem}.strict").read_bytes().decode("ascii")
    standard = _standard(env, capture, version, (CAPTURES / f"{device}-switch.out").read_text())

    strict = project("exos", "config", standard)
    assert strict.refused is None and strict.coverage == "allowlist"
    _assert_subset(standard, strict)
    assert len(split_lines(old)) == len(strict.provenance)
    for number, ((expected, _), (before, _), (after, _)) in enumerate(
        zip(split_lines(old), split_lines(standard), split_lines(strict.text), strict=True), start=1
    ):
        if markers.contains_placeholder(before):
            assert markers.is_hidden_line("exos", after), f"placeholder on line {number} was exposed"
        else:
            assert expected == after, f"visibility changed on line {number}"
    assert project("exos", "config", strict.text).text == strict.text
    assert project("exos", "config", old).text == old


def test_exos_strict_keeps_canaries_hidden_after_the_standard_read(env):
    standard = _standard(env, CONFIG.encode(), EXOSVM_VERSION, (CAPTURES / "vm-switch.out").read_text())
    strict = project("exos", "config", standard)
    assert strict.refused is None
    _assert_subset(standard, strict)
    assert "create vlan <REDACTED>" in standard
    assert "SECRET-BANNER-SENTINEL" in standard
    assert "SECRET-BANNER-SENTINEL" not in strict.text
    assert "create vlan Users\n" in strict.text
    assert "configure vlan Users add ports 7 untagged\n" in strict.text
    assert project("exos", "config", strict.text).text == strict.text
