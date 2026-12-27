"""Direct checks of the stored plan decisions in isolation."""

import subprocess
import sys
from unittest.mock import Mock

import pytest

from netops_core.api import Rejected, STATE_UNREADABLE
from netops_core.plugins.ar.adapter import eos_save
from netops_core.plugins.ar.plan import aread as eos
from netops_core.plugins.ju.plan import aread as junos


@pytest.fixture
def approval_off_unless_set():
    """Direct layer checks need no role approval settings."""


@pytest.fixture
def profiles_loaded_once():
    """Avoid loading Admin profiles for direct layer checks."""


@pytest.mark.parametrize("family, platform", [("ar", "eos"), ("ju", "junos")])
def test_read_layer_in_isolation(family, platform):
    script = f"""
import importlib
import sys
from netops_core import plugins

root = "netops_core.plugins.{family}"
layer = importlib.import_module(root + ".plan.aread")
assert layer.engine__impact_platforms() == "{platform}"
assert layer.engine__batch_platforms() == "{platform}"
assert list(layer.engine__batch_rollback()) == ["{platform}"]
checks = layer.engine_read__read_plan(dict(platform="{platform}", op="update"))
if "{family}" == "ar":
    assert not checks[0]() and not checks[1](())
    checks[2]()
else:
    assert not checks[0](None, None) and not checks[1]()
assert not {{"PACKAGES", "PLUGINS"}}.intersection(vars(plugins))
assert not plugins._ROLES
assert not {{"netops_admin", "netops_auditor", "netops_helper"}}.intersection(sys.modules)
assert all(name == root or name.startswith(root + ".") for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=60)


def test_batch_rollback_evidence():
    assert eos.engine__batch_rollback() == {"eos": "timed EOS configuration session commit timer"}
    assert junos.engine__batch_rollback() == {"junos": "Junos commit confirmed and complete configuration readback"}


@pytest.mark.parametrize("platform, expected", [("eos", False), ("nxos", False), ("exos", True)])
def test_save_platforms(platform, expected):
    _, needs_switch_check, _ = eos.engine_read__read_plan({"platform": platform, "op": "save"})
    assert needs_switch_check(("nxos",)) is expected


def test_eos_save_validates_the_stored_command():
    plan = dict(platform="eos", op="save", table=eos_save.TABLE, key=eos_save.TABLE,
                commands=[eos_save.COMMAND], inverse=[], safeguard_id=None,
                predicted={"before": eos_save.parse_diff(""), "after": eos_save.parse_diff("")})
    invalid, _, _ = eos.engine_read__read_plan(plan)
    assert not invalid()
    plan["commands"] = []
    assert invalid()


@pytest.mark.parametrize("platform, value, valid", [("eos", True, True), ("eos", 1, False), ("ios", True, False)])
def test_acl_attachment(platform, value, valid):
    plan = dict(platform=platform, table="ip-access-list", acl_attachment_links={"Ethernet1:in": value})
    _, _, check = eos.engine_read__read_plan(plan)
    if valid:
        assert check() is None
    else:
        with pytest.raises(Rejected) as refused:
            check()
        assert refused.value.reasons == ["plan holds invalid EOS ACL attachment state"]
        assert refused.value.reason_codes == [STATE_UNREADABLE]


@pytest.mark.parametrize("platform, table, bound, invalid_pin, expected", [
    ("junos", "system-reboot", False, False, False),
    ("junos", "system-reboot", False, True, True),
    ("junos", "interface", False, False, True),
    ("fortios", "interface", True, False, False),
    ("ios", "interface", False, False, True),
])
def test_host_key_binding_precedes_pin_check(platform, table, bound, invalid_pin, expected):
    plan = dict(platform=platform, table=table, host_key_fingerprint="fixture")
    invalid, _ = junos.engine_read__read_plan(plan)
    pin = Mock(return_value=invalid_pin)
    assert invalid(lambda item: bound, pin) is expected
    assert pin.call_count == int(bound or table == "system-reboot")


@pytest.mark.parametrize("platform, link, after, expected", [
    ("junos", "up", {}, False), ("junos", "down", {}, False), ("junos", "unknown", {}, True),
    ("junos", "up", {"speed": "auto"}, True), ("ios", "down", {}, True),
])
def test_link_state_only_for_junos_speed_removal(platform, link, after, expected):
    plan = dict(platform=platform, table="interface", link_before=link,
                predicted={"before": {"speed": "auto"}, "after": after})
    _, invalid = junos.engine_read__read_plan(plan)
    assert invalid() is expected
