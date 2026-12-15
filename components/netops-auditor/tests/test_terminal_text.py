"""Text output of the Auditor CLI shows values from a configuration as data (control characters, CWE-150).

The configuration is synthetic: an interface whose name carries terminal control characters. The tests run the real
`run` command, capture its text output in memory and compare it with the JSON output of the same run.
"""
import json
import unicodedata
from pathlib import Path

import pytest

from netops_auditor import cli

FIXTURES = Path(__file__).parent / "fixtures"
TENANT = "tenant-a"
DEVICE = "fw-example"
WAN_RULE = "fortios.mgmt.wan-admin-access"

# ESC sequences (clear screen, cursor home), CR (overwrites the start of the line), BEL, C1 CSI, DEL, a bidi override,
# between ordinary Czech and multilingual letters, which have to stay readable.
HOSTILE = "wan\x1b[2J\x1b[Hx\rEVIL\x07\x9b31m\x7f\u202e-příliš-žluťoučký-日本語-кот"
READABLE = "příliš-žluťoučký-日本語-кот"
SHOWN = r"wan\x1b[2J\x1b[Hx\rEVIL\x07\x9b31m\x7f\u202e-příliš-žluťoučký-日本語-кот"
PLAIN = "wan-plain"


def config(name):
    text = (FIXTURES / "fortios_clean.conf").read_text(encoding="utf-8")
    assert text.count('"wan1"') == 2
    text = text.replace('"wan1"', '"%s"' % name)
    old = "        set allowaccess ping\n"
    assert text.count(old) == 1
    return text.replace(old, "        set allowaccess ping https ssh\n")


def run(capsys, tmp_path, name, *, as_json=False, device=DEVICE):
    path = tmp_path / "device.conf"
    path.write_text(config(name), encoding="utf-8")
    argv = ["run", "--platform", "fortios", "--tenant", TENANT, "--device", device, "--config", str(path)]
    if as_json:
        argv.append("--json")
    code = cli.main(argv)
    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    return captured.out


def dangerous(text):
    return sorted({char for char in text if char != "\n" and unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp")})


def test_text_output_marks_control_characters_and_keeps_names_readable(tmp_path, capsys):
    out = run(capsys, tmp_path, HOSTILE)
    assert dangerous(out) == []
    assert "\r" not in out
    objects = [line for line in out.splitlines() if line.startswith("  object: ") and "EVIL" in line]
    assert objects, out
    assert all(SHOWN in line for line in objects)
    assert READABLE in out


def test_text_output_keeps_count_order_and_layout_of_findings(tmp_path, capsys):
    hostile = run(capsys, tmp_path, HOSTILE)
    plain = run(capsys, tmp_path, PLAIN)
    report = json.loads(run(capsys, tmp_path, HOSTILE, as_json=True))
    heads = lambda out: [line for line in out.splitlines() if line.startswith("[")]
    assert heads(hostile) == heads(plain)
    assert len(hostile.splitlines()) == len(plain.splitlines())
    assert len(heads(hostile)) == report["summary"]["total"]
    assert [item["rule_id"] for item in report["findings"] if item["rule_id"] == WAN_RULE]
    ordered = [line.split("] ")[1].split(" ")[0] for line in heads(hostile)]
    assert ordered == [item["rule_id"] for item in report["findings"]]


def test_json_output_keeps_the_original_value(tmp_path, capsys):
    report = json.loads(run(capsys, tmp_path, HOSTILE, as_json=True))
    keys = [item["object_key"] for item in report["findings"] if item["rule_id"] == WAN_RULE]
    assert keys == ["system interface/" + HOSTILE]
    evidence = [item["evidence"]["interface"] for item in report["findings"] if item["rule_id"] == WAN_RULE]
    assert evidence == [HOSTILE]


def test_text_output_marks_control_characters_in_evidence_and_header(tmp_path, capsys):
    out = run(capsys, tmp_path, HOSTILE, device="fw\x1b[31m-example\x9b")
    assert dangerous(out) == []
    assert "device: fw\\x1b[31m-example\\x9b\n" in out
    assert r'evidence: interface="wan\x1b[2J' in out or r'interface="wan\u001b[2J' in out
    assert "\\x9b31m" in out


def test_error_message_marks_control_characters(tmp_path, capsys):
    directory = tmp_path / "dir\x1b[2J\x9b"
    directory.mkdir()
    argv = ["run", "--platform", "fortios", "--tenant", TENANT, "--device", DEVICE, "--config", str(directory)]
    assert cli.main(argv) == cli.EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert dangerous(captured.err) == []
    assert "dir\\x1b[2J\\x9b: not a regular file" in captured.err
