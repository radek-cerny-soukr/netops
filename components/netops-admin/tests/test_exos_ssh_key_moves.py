"""after a reboot the X435-8P-4S (ExtremeXOS 33.7.1.6-patch1-11) printed the user keys of
module exsshd in another order. `show configuration difference primary | count` answered Total lines: 18 although the
set of lines was the same (the create and configure line of one key moved to the front of
their lists). Helper config_diff and the Auditor take such exact moves as no change through the P/xt function
netops_core.plugins.xt.identity.exos_config.difference_lines (_without_ssh_key_moves); Admin reads the same counted comparison with
context 256 through that function, so the moves neither block a change as unsaved nor appear in the save preview.

The configuration around the keys is the real X435-8P-4S dump of the golden tree; key names, key data and user names
are synthetic.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fake_exos import counted
from test_execute_exos import make_runtime, request
from test_exos_switch_dhcp import ServiceExos

from netops_admin import execute, plugin_host
from netops_core.plugins.xt.identity import exos_config

exos_save = plugin_host.xt_layer("adapter.exos_save")

exec_exos = plugin_host.xt_layer("adapter.exec_exos")

GOLDEN = (Path(__file__).parent / "golden/exos/33.7.1.6-patch1-11/X435-8P-4S/show-configuration"
          / "X435-8P-4S__normal-redacted-secrets.conf")
KEY_DATA = "AAAAB3NzaC1yc2EAAAADAQABAAABAQ" + "C" * 40
KEYS = ("example-key01", "example-key02", "service-key")
HEADER = ("--- primary.cfg          \tSun Dec  6 18:39:14 2026\n\n"
          "+++ Running Configuration\tSun Dec  6 18:41:43 2026\n")


def _create(name):
    return "create sshd2 user-key %s %s" % (name, KEY_DATA)


def _bind(name, user):
    return "configure sshd2 user-key %s add user %s" % (name, user)


def _configurations(service_user="operator03"):
    """(saved, running) lines: the X435 dump with three keys in module exsshd, the service key last in the saved
    file and first in running after the reboot."""
    dump = GOLDEN.read_text().split("\n", 1)[1].splitlines()
    at = dump.index("enable ssh2") + 1
    saved_keys = [_create(KEYS[0]), _create(KEYS[1]), _create(KEYS[2]),
                  _bind(KEYS[0], "operator01"), _bind(KEYS[1], "operator02"), _bind(KEYS[2], "operator03")]
    running_keys = [_create(KEYS[2]), _create(KEYS[0]), _create(KEYS[1]),
                    _bind(KEYS[2], service_user), _bind(KEYS[0], "operator01"), _bind(KEYS[1], "operator02")]
    return dump[:at] + saved_keys + dump[at:], dump[:at] + running_keys + dump[at:]


def _difference(saved, running, context):
    """The native unified comparison as the switch prints it: the moved create line is added before the two other
    creates and removed after them, the moved binding replaces the removed create and is removed at the end."""
    first = next(index for index, line in enumerate(saved) if line.startswith("create sshd2 user-key"))
    body = ([" " + line for line in saved[max(0, first - context):first]]
            + ["+" + running[first]]
            + [" " + saved[first], " " + saved[first + 1]]
            + ["-" + saved[first + 2], "+" + running[first + 3]]
            + [" " + saved[first + 3], " " + saved[first + 4]]
            + ["-" + saved[first + 5]]
            + [" " + line for line in saved[first + 6:first + 6 + context]])
    start = max(0, first - context) + 1
    old = sum(1 for line in body if line[0] in " -")
    new = sum(1 for line in body if line[0] in " +")
    return HEADER + "@@ -%d,%d +%d,%d @@\n" % (start, old, start, new) + "\n".join(body) + "\n"


def test_the_reconstructed_comparison_has_the_measured_line_count():
    # the plain comparison (default context 3) of the reboot: Total lines: 18 on the switch
    saved, running = _configurations()
    assert sorted(saved) == sorted(running) and saved != running
    plain = _difference(saved, running, 3)
    assert counted(plain).splitlines()[-1] == "Total lines: 18"
    # the counted read of Admin, Helper and Auditor (context 256) shows every line from the first one: the moves are
    # attributed to module exsshd and are no change
    text = exos_config.counted_body(counted(_difference(saved, running, 256)))
    assert exos_config.difference_lines(text, "primary.cfg", allow_untimed_header=True) == ()


def _switch(diff):
    transport = ServiceExos("x440", "ntp-server")
    transport.unsaved = True  # the prompt marker after the reboot is not trusted alone
    transport.diff = diff
    return transport


def test_moved_user_keys_do_not_block_a_change_as_unsaved(tmp_path):
    saved, running = _configurations()
    transport = _switch(_difference(saved, running, 256))
    assert exos_save.comparison(transport.query, "primary") == ("", ())
    assert exec_exos.running_is_saved(transport)
    runtime = make_runtime(tmp_path, transport)
    preview = execute.preview(runtime, "sw", request(table="vlan", key="guest", op="create"))
    assert preview["result"] == "ready" and exec_exos.UNSAVED not in preview["reasons"], preview


def test_moved_user_keys_are_no_unsaved_change_in_the_save_preview(tmp_path):
    saved, running = _configurations()
    transport = _switch(_difference(saved, running, 256))
    runtime = make_runtime(tmp_path, transport)
    change = request(table="startup-config", key="startup-config", op="save", changes={})
    preview = execute.preview(runtime, "sw", change)
    assert preview["result"] == "ready", preview
    before = preview["predicted"]["before"]
    assert before["prompt_dirty"] is True and before["unsaved_changes"] is False
    assert before["changed_lines"] == 0 and before["diff"] == []


@pytest.mark.parametrize("context", [256, 3], ids=["changed-binding", "unattributed-moves"])
def test_a_changed_binding_or_an_unattributed_comparison_still_blocks(tmp_path, context):
    # another user bound to the moved key is a real change; a comparison whose module header is outside its context
    # cannot attribute the moves to exsshd and keeps them as changes (fail-closed)
    saved, running = _configurations("operator04" if context == 256 else "operator03")
    transport = _switch(_difference(saved, running, context))
    assert not exec_exos.running_is_saved(transport)
    runtime = make_runtime(tmp_path, transport)
    preview = execute.preview(runtime, "sw", request(table="vlan", key="guest", op="create"))
    assert preview["result"] == "rejected" and exec_exos.UNSAVED in preview["reasons"], preview
