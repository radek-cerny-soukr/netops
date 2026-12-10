"""Upgrade from 1.0.18: recover and undo of a FortiOS operation of Admin 1.0.18 on a device whose configuration holds
a value of class credential-attribute (1.0.19, docs/security/secret-classes.md).

Admin 1.0.18 published such a value (an SDN connector `service-account-key` that the field policy does not list) in
the public text its plan hashed (rest_sha256, secret_digest). 1.0.19 masks it. recover and the undo of the operation
compare the device with that plan also as 1.0.18 published it (fortios_redact.Public.released, which does not apply
the class and is never shown; docs/security/redaction-versions.md rule 4), so such a value alone is no change.

The state in fixtures/fortios_operation_1_0_18 was written by Admin 1.0.18 itself (make_fixture.py, PROVENANCE.md):
an operation interrupted after its write (the safeguard installed) and a confirmed operation, each with its state
directory, audit log, the blocks the simulated FortiGate received and the outcome of recover and of the undo preview
under 1.0.18. The 1.0.19 Admin finds this state after the upgrade and runs recover and the undo through the real
execute, engine, redaction and journal against the simulated FortiGate (the transport).
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path

import pytest
from netops_admin import engine, execute, fortios_redact
from test_af2_fortios_redaction import RedactingFortiOS, _keyed_runtime, _request, leaks

FIXTURE = Path(__file__).parent / "fixtures" / "fortios_operation_1_0_18"
# the key of the state directory of the test (state/secret-tag.key is not stored with the fixture)
KEY = b"k" * 32
# Published by 1.0.18, masked by 1.0.19: an unlisted credential field of a newer firmware (DERIVED in the syntax of
# the FortiOS 7.6.8 SDN connector, netops-core/tests/fixtures/secret_value_probes.py fos-sdn-kubernetes-secret-token).
PUBLISHED = "PrbAdm18Attr7Kq2Lw9Xc4Vn8Bz1Hf3"
SDN = ["config system sdn-connector",
       '    edit "k8s-prb"',
       "        set type kubernetes",
       '        set server "192.0.2.80"',
       "        set server-port 6443",
       '        set service-account-key "%s"' % PUBLISHED,
       "    next",
       "end"]
# The VAP block of the FortiGate-60F 7.6.8 capture (tests/v1/fixtures/fortios_60f_7_6_8_show.conf, lines 7810-7827,
# anonymised values): its plain sae-password is a secret field of the field policy, masked by 1.0.18 already.
SAE = ("fixture-value-4901", "fixture-value-4908")
VAP = ["config wireless-controller vap",
       '    edit "fixture-value-4894"',
       '    set mesh-backhaul "fixture-value-4895"',
       '    set ssid "fixture-value-4896"',
       '    set security "fixture-value-4897"',
       '    set pmf "fixture-value-4898"',
       '    set sae-h2e-only "fixture-value-4899"',
       '    set schedule "fixture-value-4900"',
       '    set sae-password "%s"' % SAE[0],
       "    next",
       '    edit "fixture-value-4902"',
       '    set ssid "fixture-value-4903"',
       '    set security "fixture-value-4904"',
       '    set pmf "fixture-value-4905"',
       '    set sae-h2e-only "fixture-value-4906"',
       '    set schedule "fixture-value-4907"',
       '    set sae-password "%s"' % SAE[1],
       "    next",
       "end"]
REASON = "undo after the upgrade"
OTHER = "PrbAdm18Other0000000000000000"


class Device(RedactingFortiOS):
    """The simulated FortiGate of the fixture: the public answers of its keyed reads, the VAP and SDN blocks."""

    def __init__(self):
        super().__init__()
        self.snapshot_extra = VAP + SDN
        self.admin_comments = {}


def keyed_runtime(tmp_path, device):
    """The runtime of the test state directory with the test key (written before the first read founds one)."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = state / "secret-tag.key"
    if not key.exists():
        key.write_bytes(KEY)
        key.chmod(0o600)
    return _keyed_runtime(tmp_path, device)


def install(name, tmp_path):
    """The state of 1.0.18 as the upgrade finds it, and the simulated FortiGate in the state it was left in."""
    source = FIXTURE / name
    for part in ("state", "audit"):
        for path in sorted((source / part).rglob("*")):
            target = tmp_path / path.relative_to(source)
            if path.is_dir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
            target.chmod(0o600)
    for directory in [tmp_path / "state", tmp_path / "audit", *(tmp_path / "state").rglob("*")]:
        if directory.is_dir():
            directory.chmod(0o700)
    stored = json.loads((source / "device.json").read_text())
    device = Device()
    for block in stored["applied_blocks"]:
        device._run(block)
    device.clock = datetime.datetime.fromisoformat(stored["clock"])
    device.applied_blocks = []
    return device, stored


def test_admin_1_0_18_published_the_value_and_1_0_19_masks_it():
    text = Device().raw_snapshot()
    released = fortios_redact.redact(text, KEY, _released=True)[0]
    current = fortios_redact.public_text(text, KEY)
    assert PUBLISHED in released and PUBLISHED not in current
    assert all(value not in released and value not in current for value in SAE)
    # the released text is kept only for the comparison with a plan of 1.0.18; the current one is what is shown
    assert current.released is not None and str(current.released) == str(released)
    assert current.secret_digest != released.secret_digest
    # without a value of the class no released text is kept
    plain = text.replace('        set service-account-key "%s"\n' % PUBLISHED, "")
    assert fortios_redact.public_text(plain, KEY).released is None


def test_recover_of_an_operation_of_1_0_18_interrupted_after_its_write(tmp_path):
    device, stored = install("interrupted", tmp_path)
    expected = stored["outcome"]
    runtime = keyed_runtime(tmp_path, device)
    running, = runtime.store.running("lab")
    assert running["plan"]["admin_version"] == "1.0.18" and "new-host" in device.addresses
    # the plan of 1.0.18 hashed the value in clear: the current public text differs from it
    assert PUBLISHED not in str(device.snapshot())
    settled = execute.recover(runtime, "lab")
    assert [(item["result"], item.get("reason"), item.get("reason_codes")) for item in settled] == [
        (expected["result"], expected["reason"], expected["reason_codes"])]
    assert expected["result"] != "unknown" and runtime.store.blocked("lab") is None
    # the safeguard of 1.0.18 returned the object; recover itself only removed the objects of that safeguard
    assert "new-host" not in device.addresses
    assert all(line in ("end", *(f"config system automation-{kind}" for kind in ("stitch", "trigger", "action")))
               or (line.startswith('delete "netops-sg-') and running["change_id"][:12] in line)
               for block in device.applied_blocks for line in block), device.applied_blocks
    published = json.dumps(settled) + (tmp_path / "audit" / "audit.jsonl").read_text()
    assert all(value not in published for value in (PUBLISHED, *SAE)) and leaks(published) == []


def test_undo_of_a_confirmed_operation_of_1_0_18(tmp_path):
    device, stored = install("confirmed", tmp_path)
    runtime = keyed_runtime(tmp_path, device)
    change_id = stored["change_id"]
    original = runtime.store.operation(change_id)
    assert original["result"] == "confirmed" and original["plan"]["admin_version"] == "1.0.18"
    preview = execute.preview_undo(runtime, change_id, REASON)
    assert preview["result"] == stored["outcome"]["result"] == "ready", preview
    record = execute.undo(runtime, change_id, REASON)
    assert record["result"] == "confirmed", record
    assert "new-host" not in device.addresses
    published = json.dumps([preview, record]) + (tmp_path / "audit" / "audit.jsonl").read_text()
    assert all(value not in published for value in (PUBLISHED, *SAE)) and leaks(published) == []


def test_a_changed_value_is_still_a_change(tmp_path):
    device, stored = install("confirmed", tmp_path)
    runtime = keyed_runtime(tmp_path, device)
    plan = runtime.store.operation(stored["change_id"])["plan"]
    assert engine.verify(plan, device.snapshot().encode("utf-8"), "after")["result"] == "match"
    device.snapshot_extra = [line.replace(PUBLISHED, OTHER) for line in device.snapshot_extra]
    verdict = engine.verify(plan, device.snapshot().encode("utf-8"), "after")
    assert verdict["result"] == "mismatch" and verdict["secrets"] == "changed", verdict
    assert all(value not in json.dumps(verdict) for value in (PUBLISHED, OTHER))
