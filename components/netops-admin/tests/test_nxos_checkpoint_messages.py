"""Named NX-OS checkpoints through the simulated interactive session."""
from copy import deepcopy

import pytest

from fake_nxos import FakeNxos, fixture

from netops_admin import plugin_host
from netops_admin.access import AccessError

exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")


def test_named_checkpoint_can_be_created_and_deleted():
    device = FakeNxos()
    spec = exec_nxos.prompt_spec(device.hostname)
    original = device._config()
    assert device.apply(["checkpoint saved"], spec) == 1
    assert device.last_answers == ["checkpoint saved\n" + fixture("checkpoint__done.txt")]
    assert device.checkpoints == {"saved": original}
    assert device.checkpoint_times == {"saved": device.now}

    assert device.apply(["no checkpoint saved"], spec) == 1
    assert device.last_answers == ["no checkpoint saved\n" + fixture("no-checkpoint__done.txt")]
    assert device.checkpoints == {}
    assert device.checkpoint_times == {}
    assert device._config() == original


@pytest.mark.parametrize(("command", "message"), [
    ("checkpoint saved", "% Checkpoint saved already exists"),
    ("no checkpoint missing", "% Checkpoint missing does not exist"),
])
def test_refused_checkpoint_command_preserves_state(command, message):
    device = FakeNxos()
    spec = exec_nxos.prompt_spec(device.hostname)
    device.apply(["checkpoint saved"], spec)
    # Make a replacement of either the saved configuration or its timestamp observable.
    device.advance(60)
    device.apply(["configure terminal", "interface Ethernet1/48", "shutdown", "end"], spec)
    running = device._config()
    checkpoints = deepcopy(device.checkpoints)
    times = device.checkpoint_times.copy()

    with pytest.raises(AccessError) as caught:
        device.apply([command], spec)
    assert device.last_answers == [f"{command}\n{message}"]
    assert str(caught.value) == f"line 1 was refused by the device: {message}"
    assert caught.value.accepted_lines == 0
    assert device.checkpoints == checkpoints
    assert device.checkpoint_times == times
    assert device._config() == running
