"""The shared steps of the Admin ask the family of a platform; the answer for every platform, and for an unknown one, is
the one that the names in the shared steps gave."""

import importlib
from types import SimpleNamespace

import pytest

from netops_admin import engine, execute, execute_clear, plugin_host
from netops_admin.errors import Rejected
from netops_core.platforms import ADMIN_PROFILES

UNKNOWN = "another_os"
MODULES = {
    "fortinet": "netops_core.plugins.ft.adapter.clear_fortinet", "extreme": "netops_core.plugins.xt.adapter.clear_extreme",
    "junos": "netops_core.plugins.ju.adapter.family_junos_clear",
    "eos": "netops_core.plugins.ar.adapter.family_eos_clear",
    "cisco": "netops_core.plugins.cs.adapter.family_cisco_clear",
}
CLEARS = {"fortios": "fortinet", "fortiadc": "fortinet", "exos": "extreme", "junos": "junos", "eos": "eos",
          "ios": "cisco", "iosxe": "cisco", "nxos": "cisco"}


class Chosen(Exception):
    pass


@pytest.fixture
def modules(monkeypatch):
    """Every clear module answers the first question of the shared clear with its own name."""
    def answer(name):
        def clear_traits(plan, target):
            raise Chosen(name)
        return clear_traits

    for name, module in MODULES.items():
        monkeypatch.setattr(importlib.import_module(module), "clear_traits", answer(name))


@pytest.mark.parametrize("platform", CLEARS)
def test_the_clear_module_of_a_platform(monkeypatch, modules, platform):
    monkeypatch.setattr(execute, "_clear_target", lambda platform, request: None)
    with pytest.raises(Chosen) as chosen:
        execute_clear._execute_clear(None, None, {"plan": {"platform": platform}}, None)
    assert chosen.value.args == (CLEARS[platform],)


def test_no_other_platform_has_a_shared_clear():
    assert set(ADMIN_PROFILES) - set(CLEARS) == {"fabric_engine", "linux", "ruckus", "ruckus_zoneflex"}


@pytest.mark.parametrize("platform", [*sorted(set(ADMIN_PROFILES) - set(CLEARS)), UNKNOWN])
def test_a_platform_without_a_clear_ends_before_a_module_is_chosen(modules, platform):
    """The real target of the request refuses it: no module answers and nothing is sent."""
    request = SimpleNamespace(table="arp", key="all", op="clear", platform=platform, attributes={}, set={}, unset=())
    with pytest.raises(Exception) as refused:
        execute_clear._execute_clear(None, None, {"plan": {"platform": platform}}, request)
    assert not isinstance(refused.value, Chosen)


def test_an_unknown_platform_is_refused():
    with pytest.raises(Rejected):
        engine.adapter_for(UNKNOWN)
    with pytest.raises(Rejected):
        plugin_host.family_layer(UNKNOWN, "adapter.clear_fortinet")


class Tagged:
    secret_tag_key = None


@pytest.mark.parametrize("platform", [*ADMIN_PROFILES, UNKNOWN, None])
def test_the_key_of_the_secret_tags_opens_for_two_platforms(platform):
    store = SimpleNamespace(secret_tag_key=lambda: b"key")
    device = SimpleNamespace(platform=platform)
    opened = execute._keyed(lambda device: Tagged(), store)(device)
    assert opened.secret_tag_key == (b"key" if platform in ("fortios", "ruckus") else None)
    # an access without the attribute takes no key on any platform
    assert not hasattr(execute._keyed(lambda device: SimpleNamespace(), store)(device), "secret_tag_key")


@pytest.mark.parametrize("platform", [*ADMIN_PROFILES, UNKNOWN])
def test_only_a_fortios_plan_with_a_snapshot_input_compares_secrets(platform):
    fortinet = plugin_host.family_layer("fortios", "plan.verify_fortinet")
    assert fortinet.compares_secrets({"platform": platform, "snapshot_input": "x"}) is (platform == "fortios")
    assert fortinet.compares_secrets({"platform": platform}) is False
    assert fortinet.compares_secrets([platform]) is False


@pytest.mark.parametrize("platform", [*ADMIN_PROFILES, UNKNOWN])
def test_only_a_fortios_policy_belongs_after_all_others(platform):
    fortinet = plugin_host.family_layer("fortios", "plan.verify_fortinet")
    policy, other = (SimpleNamespace(table=table) for table in (engine.fortios.POLICY_TABLE, "firewall address"))
    assert fortinet.creates_last({"platform": platform}, policy) is (platform == "fortios")
    assert fortinet.creates_last({"platform": platform}, other) is False
