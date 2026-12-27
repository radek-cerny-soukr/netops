"""Direct EOS planning contracts, independent of role and registry bindings."""

import hashlib
import importlib.util
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netops_core import api
from netops_core.plugins.ar import plan
from netops_core.plugins.ar.plan import eos


CONFIG = """! Command: show running-config
! device: leaf (Switch, EOS-4.36.1F)
vlan 10-12
!
interface Ethernet1
   description old
   switchport access vlan 10
!
end
"""


def test_direct_import_keeps_other_layers_and_roles_unloaded():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ar.plan import eos
assert eos.interface_kind("Ethernet1") == "ethernet"
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert not plugins._ROLES and not {"PLUGINS", "PACKAGES"}.intersection(vars(plugins))
assert {m for m in sys.modules if m.startswith("netops_core.plugins.")} == {
    "netops_core.plugins.ar", "netops_core.plugins.ar.plan", "netops_core.plugins.ar.plan.eos"
}
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def test_snapshot_and_interface_commands():
    snapshot = eos.load(CONFIG, "4.36.1F")
    assert snapshot.vlans == {"1", "10", "11", "12"}
    entry = snapshot._entry("interface", "Ethernet1", snapshot.interfaces["Ethernet1"])
    assert snapshot.entry_state(entry) == ({"description": "old"}, [])
    profile = SimpleNamespace(table="interface")
    assert eos.render_update(profile, "Ethernet1", {"description": "new", "admin-state": "disabled"}, []) == [
        "configure terminal", "interface Ethernet1", "shutdown", "description new", "end"]
    assert eos.render_update(profile, "Ethernet1", {"description": "old"}, ["admin-state"]) == [
        "configure terminal", "interface Ethernet1", "description old", "no shutdown", "end"]


def test_refusals_use_core_errors_and_preserve_codes():
    with pytest.raises(api.SnapshotRejected) as refused:
        eos.load(CONFIG.removesuffix("end\n"), None)
    assert refused.value.category == api.SNAPSHOT_INCOMPLETE
    assert refused.value.reason_codes == [api.ANSWER_UNREADABLE]
    assert refused.value.reasons == ["snapshot does not end with 'end'; the running configuration is cut off"]
    with pytest.raises(api.Rejected) as refused:
        eos.render_update(SimpleNamespace(table="interface"), "Ethernet1", {"mtu": 67}, [])
    assert refused.value.reason_codes == [api.VALUE_INVALID]
    assert refused.value.reasons == ["mtu must be a number 68..65535"]


@pytest.fixture
def adapter():
    # Keep the test callbacks and the lazy profile cache private to this test.
    module = importlib.util.module_from_spec(eos.__spec__)
    eos.__spec__.loader.exec_module(module)
    return module


def test_vlan_conversions_use_the_host_callbacks(adapter):
    numbers = Mock(return_value={10, 11})
    text = Mock(return_value="10-11")
    adapter.bind_vlan(numbers=numbers, text=text)
    profile = SimpleNamespace(table="vlan-membership")
    assert adapter.render_update(profile, "Ethernet1", {"allowed-vlans": "11,10"}, []) == [
        "configure terminal", "interface Ethernet1", "switchport trunk allowed vlan 10-11", "end"]
    numbers.assert_called_once_with("11,10")
    text.assert_called_once_with({10, 11})


def test_first_matching_e21_profile_reads_omits_and_predicts(adapter, monkeypatch):
    first = SimpleNamespace(TABLES={"shared"}, entries=Mock(), without_object=Mock(return_value=["!", "end"]),
                            snapshot_after=Mock(return_value="prediction"))
    second = SimpleNamespace(TABLES={"shared", "access"})
    third = SimpleNamespace(TABLES={"forwarding"})
    for name, module in (("eos_management_profiles", first), ("eos_access_profiles", second),
                         ("eos_forwarding_profiles", third), ("eos_bgp", SimpleNamespace(TABLE="bgp"))):
        monkeypatch.setattr(plan, name, module, raising=False)
    for name in ("eos_acl", "eos_dhcp", "eos_l2", "eos_l3", "eos_routing", "eos_services", "eos_identity"):
        monkeypatch.setattr(plan, name, SimpleNamespace(TABLES=set()), raising=False)

    assert adapter.E21_MODULES == (first, second, third)
    assert adapter.E21_TABLES == frozenset({"shared", "access", "forwarding"})
    assert adapter.e21_module("shared") is first
    assert adapter.e21_module("access") is second
    assert adapter.e21_module("forwarding") is third
    assert adapter.e21_module("unknown") is None
    snapshot = adapter.load(CONFIG, None)
    assert snapshot.entries("shared") is first.entries.return_value
    first.entries.assert_called_once_with(snapshot, "shared", adapter.Entry)
    assert snapshot.rest_digest("shared", "item") == hashlib.sha256(b"end").hexdigest()
    first.without_object.assert_called_once_with(snapshot.lines, "shared", "item")
    change = {"table": "shared", "key": "item", "firmware": snapshot.firmware, "predicted": {"after": {}}}
    assert adapter.snapshot_after(CONFIG, change) == "prediction"
    predicted, request = first.snapshot_after.call_args.args
    assert predicted.lines == snapshot.lines and request is change
