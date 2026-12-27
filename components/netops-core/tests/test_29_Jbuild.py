"""Direct Junos plan checks in isolation from role bindings."""

import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core import api
from netops_core.plugins.ju.plan import junos


def test_plan_import_and_snapshot_do_not_load_roles_or_other_plugins():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ju.plan import junos

assert junos.load("set version 1\\n", "1").firmware == "1"
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
    "netops_core.plugins.ju", "netops_core.plugins.ju.plan", "netops_core.plugins.ju.plan.junos"
}
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(("text", "category", "code", "reason"), [
    ("set version 1", api.SNAPSHOT_INCOMPLETE, api.ANSWER_UNREADABLE,
     "snapshot does not end with a line break; the configuration is cut off"),
    ("set version 2\n", api.SNAPSHOT_FIRMWARE_MISMATCH, api.ADMIN_CONFIGURATION_INVALID,
     "snapshot was taken on Junos 2, not on the configured 1"),
])
def test_snapshot_refusal(text, category, code, reason):
    with pytest.raises(api.SnapshotRejected) as refused:
        junos.load(text, "1")
    assert refused.value.category == category
    assert refused.value.reason_codes == [code]
    assert refused.value.reason_codes[0] is code
    assert refused.value.reasons == [reason]


def test_membership_edits_target_the_range_and_refuse_shared_changes():
    path = "interfaces interface-range Edge unit 0 family ethernet-switching"
    text = ("set version 1\nset vlans Blue vlan-id 10\nset vlans Green vlan-id 20\n"
            "set interfaces interface-range Edge member ge-0/0/1\n"
            f"set {path} interface-mode access\nset {path} vlan members Blue\n")
    profile = SimpleNamespace(table="vlan-membership")
    before, after = {"access-vlan": "Blue"}, {"access-vlan": "Green"}
    snapshot = junos.load(text, "1")
    assert junos.prechecks(snapshot, profile, "update", "ge-0/0/1", after) == []
    assert junos._membership_lines(snapshot, "ge-0/0/1", before, after) == [
        f"delete {path} vlan members", f"set {path} vlan members Green",
    ]
    shared = junos.load(text + "set interfaces interface-range Edge member ge-0/0/2\n", "1")
    with pytest.raises(api.Rejected) as refused:
        junos.prechecks(shared, profile, "update", "ge-0/0/1", after)
    assert refused.value.reason_codes == ["inherited_shared"]
    assert refused.value.reasons == [
        "members of ge-0/0/1 is inherited from interface-range Edge, which also configures ge-0/0/2; "
        "Admin edits the source of the statement, so the change would reach those ports too and is refused"
    ]


def test_irb_render_inverse_and_batch_order():
    snapshot = junos.load("set version 1\nset vlans Blue l3-interface irb.10\n", "1")
    args = snapshot, "irb", "irb.10", {"vlan": "Blue"}, {"vlan": "Green"}
    forward = junos.render_state(*args)
    inverse = junos.render_inverse(*args)
    start = ["set cli screen-width 1024", "configure exclusive"]
    end = ['commit confirmed 10 comment "netops-change"', "exit configuration-mode"]
    edits = ["delete vlans Blue l3-interface", "set vlans Green l3-interface irb.10"]
    undo = ["delete vlans Green l3-interface", "set vlans Blue l3-interface irb.10"]
    assert forward == [*start, "show | compare | no-more", *edits, "show | compare", *end]
    assert inverse == [*start, "show | compare | no-more", *undo, "show | compare", *end]
    assert junos.batch_commands([{"commands": forward}, {"commands": inverse}], "commands") == [
        *start, "show | display set | no-more", *edits, *undo, "show | compare rollback 0 | no-more", *end,
    ]
