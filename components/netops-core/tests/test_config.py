from dataclasses import replace

import pytest

from netops_core import config
from netops_core.inventory import Device, InventoryError


ENTRY = Device("edge", "example", None, None, "edge", None, None, None, {}, {})


def test_missing_before_unknown_with_consumer_diagnostics():
    entry = replace(ENTRY, helper={"extra": True}, auditor={"extra": True})
    for role in ("helper", "auditor"):
        with pytest.raises(InventoryError, match="missing fields: z, a") as caught:
            config.section(entry, role, required=("z", "a"), allowed=("z", "a"))
        if role == "helper":
            assert caught.value.helper_field == ("helper.z, helper.a", "are missing")
        else:
            assert caught.value.diagnostic == ("inventory.devices[].auditor.z", "required")


@pytest.mark.parametrize("role,item,reason", [
    ("helper", [], "a list of 0 entries"),
    ("auditor", "abc", "a string of 3 characters"),
    ("auditor", {"z": 1, "b": 2}, "unknown fields: b, z"),
])
def test_bad_section(role, item, reason):
    with pytest.raises(InventoryError, match=reason):
        config.section(replace(ENTRY, **{role: item}), role, required=(), allowed=())


def test_groups_preserve_order_and_absence():
    names = ["z" * 32, "a.b-1", "0", "1", "2", "3", "4", "5"]
    entry = replace(ENTRY, helper={"inventory_groups": names})
    item = config.section(entry, "helper", required=(), allowed=("inventory_groups",))
    assert config.checked_inventory_groups("edge", item) == tuple(names)
    assert config.target_inventory_groups(item) == frozenset(names)
    assert config.checked_inventory_groups("edge", {}) == ()


@pytest.mark.parametrize("names", [None, [], ["switch"], ["router"], ["firewall"], ["A"],
                                    ["x", "x"], [{}], ["a" * 33], list("123456789")])
def test_invalid_groups(names):
    item = {"inventory_groups": names}
    assert config.target_inventory_groups(item) is None
    with pytest.raises(InventoryError, match="inventory_groups"):
        config.checked_inventory_groups("edge", item)


def test_auditor_sections_and_source():
    channel = config.checked_channel("edge", "ssh", ("file", "ssh"))
    assert config.checked_source("edge", channel, None, rest_channel="https") is None
    assert config.checked_required_sections("edge", ["a", "a"]) == ("a", "a")
    with pytest.raises(InventoryError, match="required_sections"):
        config.checked_required_sections("edge", [" "])
    with pytest.raises(InventoryError, match="null byte"):
        config.checked_source("edge", "https", "https://host\0", rest_channel="https")
    assert config.checked_tls_fingerprint("edge", "https", "AB" * 32, rest_channel="https") == "ab" * 32


def test_channel_target():
    def check(entry, channel="ssh", **kw):
        config.check_channel_target("edge", channel, entry, inherited=kw.get("inherited", False),
                                    public_key_platform=kw.get("platform"))

    check(ENTRY, "file")
    with pytest.raises(InventoryError, match="credential"):
        check(ENTRY, inherited=True)
    entry = replace(ENTRY, credential="ref")
    check(entry, inherited=True)
    with pytest.raises(InventoryError, match="address"):
        check(entry)
    direct = replace(entry, address="example.invalid", host_key_fingerprint="pin")
    check(direct)
    with pytest.raises(InventoryError, match="host_key must"):
        check(direct, platform="interactive")


def require(ok, message, *, field, code):
    if not ok:
        raise ValueError(field, code)


def test_admin_fields_and_bounds():
    data = dict(platform="example", address="example.invalid", host_key_fingerprint="SHA256:" + "A" * 43,
                vault="path", credential="ref", check_credential="other")
    options = dict(allowed=set(data), platforms=("example",), require=require, shown=str)
    config.check_admin_device("edge", data, **options)
    with pytest.raises(ValueError) as caught:
        config.check_admin_device("edge", dict(data, address="a\0b"), **options)
    assert caught.value.args == ("config.devices[].address", "control-character")
    assert config.integer(1, "port", 1, 65535, require=require) == 1
    with pytest.raises(ValueError, match="integer"):
        config.integer(True, "port", 1, 65535, require=require)
