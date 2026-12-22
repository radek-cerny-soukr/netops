"""Freeze the FortiOS/FortiADC golden texts of the strict port check (PROVENANCE.md).

Run with the sources of one release first on the import path (no network, no device):

    PYTHONPATH=<release>/components/netops-core/src:<release>/components/netops-helper/src:<release>/src \
        python -B make_golden.py --release 1.0.17|standard --repo <repository> --out <directory>

``1.0.17`` writes what the released allowlist redactor (configuration.redact with the 1.0.17 field policy of the
firmware, backup policy for kind backup) made of each capture; ``standard`` writes the standard text of the tree
under test (the same call with its policy; a backup shares the policy, which the run checks).  Each run writes a
manifest with the SHA-256 of every capture and output.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

REAL = "components/netops-helper/tests/fixtures/real/fortinet/"
HERE = "components/netops-core/tests/fixtures/disclosure-strict/forti/"
KNOWN = "StrictE6KnownSyntheticQv"  # a known secret of the synthetic target (forbidden value)
FORTIADC = ("FortiADC-KVM", "7.6.7", "0676")
FG60F = ("FortiGate-60F", "7.6.8", "3744")
FG80F = ("FortiGate-80F", "8.0.2", "0251")
FG80F_803 = ("FortiGate-80F", "8.0.3", "0253")
# name, platform, firmware, capture, kinds, known secrets of the target
CAPTURES = (
    ("fortiadc-7.6.7-live", "fortiadc", FORTIADC, "tests/v1/fixtures/fortiadc_7_6_7_full_export.conf", ("config",), ()),
    ("fortios-7.6.8-60f", "fortios", FG60F, "tests/v1/fixtures/fortios_60f_7_6_8_show.conf", ("config", "backup"), ()),
    ("fortios-7.6.8-clean", "fortios", FG60F, "tests/v1/fixtures/fortios_clean.conf", ("config", "backup"), ()),
    ("fortios-8.0.2-80f-vlans", "fortios", FG80F,
     REAL + "fortigate80f_8.0.2_build0251/captures_20261110/vlan_config.txt", ("config",), ()),
    ("fortios-8.0.2-80f-ports", "fortios", FG80F,
     REAL + "fortigate80f_8.0.2_build0251/captures_20261110/managed_ports_config.txt", ("config",), ()),
    ("fortios-8.0.3-80f-lldp", "fortios", FG80F_803, REAL + "fortigate80f_8.0.3_build0253/lldp_profile_full.txt",
     ("config",), ()),
    ("fortios-7.6.8-synthetic", "fortios", FG60F, HERE + "synthetic-7.6.8.conf", ("config", "backup"), (KNOWN,)),
)
UNCLASSIFIED = "<UNVERIFIED:unclassified-field>"
_HIDDEN_VALUE = re.compile(r"(?m)^((?:    set [^ \n]+|edit) )" + re.escape(UNCLASSIFIED) + "$")


def hidden_values(text: str) -> str:
    """The live FortiADC export with each value and edit name 1.0.17 hid replaced by a distinct synthetic value."""
    counter = iter(range(1, 1 << 20))
    return _HIDDEN_VALUE.sub(lambda match: match.group(1) + "fixture-hidden-%d" % next(counter), text)


def standard_hidden_values(text: str) -> str:
    """The standard text of hidden_values(capture), from the standard text of the capture."""
    counter = iter(range(1, 1 << 20))
    pattern = re.compile(r"(?m)^((?:    set [^ \n]+|edit) )(?:" + re.escape(UNCLASSIFIED) + "|"
                         + re.escape(json.dumps(UNCLASSIFIED)) + ")$")
    return pattern.sub(lambda match: match.group(1) + "fixture-hidden-%d" % next(counter), text)


def redact(platform, firmware, capture, kind, known, release):
    from netops_helper import configuration
    if release == "1.0.17":
        from netops_helper import config_fortiadc, config_fortios
        services = {}
    else:
        from netops_core.plugins.ft.disclosure import config_fortiadc, config_fortios
        services = {"configuration": configuration}
    if platform == "fortios":
        policy = config_fortios.policy_for(firmware, backup=kind == "backup", **services)
    else:
        policy = config_fortiadc.policy_for(firmware, **services)
    content, hidden, count = configuration.redact(capture, known, "all", policy=policy)
    return content.page(0, content.total)[0], count


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--release", choices=("1.0.17", "standard"), required=True)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    arguments = parser.parse_args()
    import netops_helper
    manifest = {"release": arguments.release, "helper": str(Path(netops_helper.__file__).parent), "outputs": []}
    for name, platform, firmware, path, kinds, known in CAPTURES:
        capture = (arguments.repo / path).read_text(encoding="utf-8")
        outputs = {}
        for kind in kinds:
            text, count = redact(platform, firmware, capture, kind, known, arguments.release)
            outputs[kind] = text
            if arguments.release == "standard" and kind != "config":
                assert text == outputs["config"], "a standard backup differs from the read: " + name
                continue
            file = name + (("." + kind) if arguments.release == "1.0.17" else "") + "." + arguments.release + ".txt"
            (arguments.out / file).write_text(text, encoding="utf-8")
            manifest["outputs"].append({"name": name, "platform": platform, "firmware": list(firmware),
                                        "kind": kind, "capture": path, "capture_sha256": sha256(capture),
                                        "known_secrets": len(known), "file": file, "sha256": sha256(text),
                                        "lines": text.count("\n"), "redacted_count": count})
        if platform == "fortiadc":
            derived = hidden_values(capture)
            assert derived != capture
            text, count = redact(platform, firmware, derived, "config", known, arguments.release)
            if arguments.release == "1.0.17":
                assert text == outputs["config"], "1.0.17 shows a value it hid in the export"
            else:
                assert text == standard_hidden_values(outputs["config"]), "derived standard text differs"
            manifest["outputs"].append({"name": name + "-values", "derived": "hidden_values", "kind": "config",
                                        "capture_sha256": sha256(derived), "sha256": sha256(text),
                                        "lines": text.count("\n"), "redacted_count": count})
    (arguments.out / ("manifest-" + arguments.release + ".json")).write_text(
        json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
