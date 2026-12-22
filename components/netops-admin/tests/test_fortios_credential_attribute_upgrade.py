"""Current redaction applies to new reads. Older operations cannot authorize recovery or undo."""
import datetime
import json
from pathlib import Path

import pytest
from netops_admin import plugin_host
from netops_admin import engine, execute
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.errors import Rejected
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


def test_only_the_current_public_form_is_created():
    current = fortios_redact.public_text(Device().raw_snapshot(), KEY,
                  configuration=plugin_host.host().configuration)
    assert all(value not in current for value in (PUBLISHED, *SAE))
    assert not hasattr(current, "released") and not hasattr(current.encode(), "released")


@pytest.mark.parametrize("name", ["interrupted", "confirmed"])
def test_a_previous_plan_cannot_authorize_recovery_or_undo(tmp_path, name):
    device, stored = install(name, tmp_path)
    runtime = keyed_runtime(tmp_path, device)
    change_id = runtime.store.running("lab")[0]["change_id"] if name == "interrupted" else stored["change_id"]
    original = runtime.store.operation(change_id)
    assert original["plan"]["admin_version"] == "1.0.18"
    assert PUBLISHED not in device.snapshot()
    with pytest.raises(Rejected, match="new preview") as caught:
        if name == "interrupted":
            execute.recover(runtime, "lab")
        else:
            execute.preview_undo(runtime, change_id, REASON)
    assert not device.applied_blocks and runtime.store.operation(change_id) == original
    assert all(value not in str(caught.value) for value in (PUBLISHED, *SAE))


def test_a_changed_value_is_still_a_change():
    device = Device()
    device.secret_tag_key = KEY
    before = device.snapshot().encode()
    plan = engine.build_plan("fortios", before, _request(), device="lab")
    assert engine.verify(plan, before, "before")["result"] == "match"
    device.snapshot_extra = [line.replace(PUBLISHED, OTHER) for line in device.snapshot_extra]
    verdict = engine.verify(plan, device.snapshot().encode(), "before")
    assert verdict["result"] == "mismatch" and verdict["secrets"] == "changed"
    assert all(value not in json.dumps(verdict) for value in (PUBLISHED, OTHER))
