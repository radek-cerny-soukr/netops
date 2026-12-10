"""Writes the stored state of tests/test_fortios_credential_attribute_upgrade.py with the Admin of 1.0.18.

Run with the Admin, Auditor, Helper, Core and `src` sources of the released 1.0.18 tree (commit 953dee64), in the
engine image of the tree, with this file and the test module copied into the tests directory and NETOPS_FIXTURE_OUT
pointing to a writable directory (see PROVENANCE.md). Execute, the planner, the redaction and the journal are those of
that release; only the FortiGate is simulated (tests/fake_fortios.py, the same file in both trees).
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil

import pytest

from approved_apply import approved_apply
from netops_admin import __version__, execute
from test_af2_fortios_redaction import _request
from test_fortios_credential_attribute_upgrade import PUBLISHED, REASON, SAE, Device, keyed_runtime

OUT = Path(os.environ.get("NETOPS_FIXTURE_OUT", "/nonexistent"))


class Interrupted(BaseException):
    """The end of the Admin process (no handler of an operation catches it)."""


def _save(tmp_path, device, name, **extra):
    out = OUT / name
    shutil.rmtree(out, ignore_errors=True)
    for part in ("state", "audit"):
        for path in sorted((tmp_path / part).rglob("*")):
            relative = path.relative_to(tmp_path)
            if path.is_dir() or path.name == "secret-tag.key" or path.name.startswith("."):
                continue
            (out / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, out / relative)
    (out / "device.json").write_text(json.dumps(dict(extra, clock=device.clock.isoformat(),
                                                     applied_blocks=device.applied_blocks), indent=1) + "\n")
    return out


def _released_tree():
    # the sources of 1.0.18: its version and no class credential-attribute (the version string of the 1.0.19 tree is
    # raised only at its release)
    assert __version__ == "1.0.18" and importlib.util.find_spec("netops_core.credential_attributes") is None


def _published(device):
    public = str(device.snapshot())
    # Admin 1.0.18 publishes the unlisted credential field and masks the listed sae-password
    assert PUBLISHED in public and all(value not in public for value in SAE)


def test_an_operation_interrupted_after_its_write(tmp_path):
    _released_tree()
    device = Device()
    runtime = keyed_runtime(tmp_path, device)
    _published(device)
    write = device.apply

    def interrupted(lines, spec):
        # the process ends right after the block that creates the object reached the device (the safeguard is armed)
        done = write(lines, spec)
        if any(line.strip() == 'edit "new-host"' for line in lines):
            raise Interrupted()
        return done

    device.apply = interrupted
    with pytest.raises(Interrupted):
        approved_apply(runtime, "lab", _request())
    device.apply = write
    assert "new-host" in device.addresses
    out = _save(tmp_path, device, "interrupted")
    # the outcome of recover under 1.0.18 itself
    settled, = execute.recover(runtime, "lab")
    stored = json.loads((out / "device.json").read_text())
    stored["outcome"] = {"result": settled["result"], "reason": settled.get("reason"),
                         "reason_codes": settled.get("reason_codes")}
    (out / "device.json").write_text(json.dumps(stored, indent=1) + "\n")


def test_a_confirmed_operation(tmp_path):
    _released_tree()
    device = Device()
    runtime = keyed_runtime(tmp_path, device)
    _published(device)
    record = approved_apply(runtime, "lab", _request())
    assert record["result"] == "confirmed", record
    out = _save(tmp_path, device, "confirmed", change_id=record["change_id"])
    # the undo preview under 1.0.18 itself
    preview = execute.preview_undo(runtime, record["change_id"], REASON)
    stored = json.loads((out / "device.json").read_text())
    stored["outcome"] = {"result": preview["result"]}
    (out / "device.json").write_text(json.dumps(stored, indent=1) + "\n")
