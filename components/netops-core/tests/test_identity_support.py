"""Registry projections and result-scoped observations against the existing catalogs."""

from dataclasses import FrozenInstanceError

import pytest

from netops_core import firmware_warnings, platforms, registry, support, tested
from netops_core.api import Capability, CapabilityKind, Family, OperatingSystem, PluginV1
from netops_core.domain import Role, RoleKeys
from netops_core.identity import CatalogOrder, DeviceIdentity, NO_BUILD, PlatformMaps, SessionIdentity


@pytest.fixture
def maps(monkeypatch):
    # Recreate the current declarations grouped by vendor, outside inventory order.
    plugins = []
    order = {}
    for family in Family:
        systems = []
        for index, spec in enumerate(platforms.MANIFEST.values()):
            if spec.vendor != family.name.lower():
                continue
            keys = RoleKeys(helper=spec.helper, auditor=spec.auditor, admin=spec.admin)
            caps = tuple(Capability(role, CapabilityKind.IDENTITY, "read", handler=platforms.device_identity)
                         for role in Role if getattr(keys, role.value))
            systems.append(OperatingSystem(spec.os, keys, caps, spec.aliases))
            order[spec.os] = CatalogOrder(
                inventory=index, admin=spec.admin_order, helper=int(spec.os != "linux"),
                helper_inventory="fortios" if spec.os == "fortios" else None,
                helper_alias_first=spec.os == "fortios", auditor_aliases=spec.auditor_aliases,
            )
        plugins.append(PluginV1(family, "1", family.name.lower(), tuple(systems)))
    monkeypatch.setitem(vars(registry), "PLUGINS", tuple(plugins))
    return PlatformMaps.from_registry(registry.Registry(Role.HELPER), order)


def test_order_keys_and_role_boundaries(maps):
    assert maps.platforms == platforms.PLATFORMS
    assert maps.auditor_platforms == platforms.AUDITOR_PLATFORMS
    assert maps.helper_inventory == platforms.HELPER_INVENTORY
    for name in ("aliases", "helper_catalogs", "admin_profiles", "auditor_catalogs"):
        actual = getattr(maps, name)
        assert list(actual.items()) == list(getattr(platforms, name.upper()).items())
        with pytest.raises(TypeError):
            actual["extra"] = "value"
    assert maps.inventory_aliases["voss"] == "fabric-engine"
    assert maps.inventory_aliases["cisco_xe"] == maps.inventory_aliases["cisco_ios"]
    assert set(maps.aliases).intersection(maps.inventory_aliases) == {"voss"}
    for profile in (*maps.platforms, *maps.aliases, *maps.admin_profiles, " VOSS ", "fortiswitch", None, []):
        assert maps.catalog_platform(profile) == firmware_warnings.catalog_platform(profile)


def test_unregistered_firmware_is_ignored(monkeypatch):
    monkeypatch.setitem(vars(registry), "PLUGINS", ())
    maps = PlatformMaps.from_registry(registry.Registry(Role.ADMIN), {})
    assert support.device_firmware(maps, "fortios", "7.6.8 build3744") is None


def test_session_and_build():
    device = DeviceIdentity("vendor", "system", "1", NO_BUILD, " model ")
    controller = DeviceIdentity("vendor", "other", "1", None, None)
    assert device.key == ("vendor", "system", "1", NO_BUILD, "MODEL")
    assert NO_BUILD is platforms.NO_BUILD
    assert SessionIdentity("target", object(), device, controller).key == (controller.key, device.key)
    with pytest.raises(FrozenInstanceError):
        device.version = "2"
    with pytest.raises(TypeError):
        DeviceIdentity("vendor", "system", "1", 1, None)


def test_registry_support_matches_every_verified_entry(maps):
    for platform, entries in tested.VERIFIED_FIRMWARE.items():
        for entry in entries:
            model, version = (None, entry) if isinstance(entry, str) else entry
            assert support.device_firmware(maps, platform, version, model)["status"] == tested.TESTED
            if model:
                assert support.device_firmware(maps, platform, version, "other")["status"] == tested.UNTESTED


def test_nested_warnings_and_selected_identity(maps):
    with support.firmware_result() as finish:
        with firmware_warnings.firmware_result() as inner:
            firmware_warnings.observe("first", "ios")
            support.observe(maps, "first", "ios", "1", identity=firmware_warnings._identity)
            firmware_warnings.observe("first", "ios", "15.9(3)M12")
            support.firmware_context().run(firmware_warnings.observe, "second", "fortinet")
            assert inner({}) == {}
        assert support.observed_identity("first").key == platforms.device_identity("cisco_ios", "1").key
        existing, first, second = finish({"warnings": ["existing"]})["warnings"]
        assert existing == "existing"
        assert (first["code"], first["platform"], first["device_version"]) == ("firmware_untested", "cisco_ios", "1")
        assert second["code"] == "firmware_version_unknown"
        assert second["verified_versions"] == list(tested.VERIFIED_FIRMWARE["fortios"])
    assert support.observed_identity("first") is None


@pytest.mark.parametrize("model_first", [False, True])
def test_separate_model_read_settles_warning(maps, model_first):
    model, version = tested.SWITCH_ENGINE_CORE_BUILDS[0]
    with support.firmware_result() as finish:
        if model_first:
            support.observe_model("target", "exos", model)
        support.observe(maps, "target", "exos", version, identity=firmware_warnings._identity)
        if not model_first:
            assert finish({})["warnings"][0]["code"] == "firmware_untested"
            support.observe_model("target", "exos", model)
        assert support.observed_identity("target").model == model
        assert finish({}) == {}
