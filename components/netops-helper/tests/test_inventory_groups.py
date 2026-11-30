"""Named group enrollment through the shared inventory reader and Helper validator."""

import pytest

from netops_helper import inventory
from test_proxy_contracts import _device, _inventory, _section, _write


def load_device(tmp_path, **fields):
    item = _device(dict(_section(), **fields))
    entry, = inventory.load(_write(tmp_path / "inventory.json", _inventory(item)))
    return entry


def test_inventory_without_groups_retains_version_2_compatibility(tmp_path):
    entry = load_device(tmp_path)
    assert inventory.FILE_VERSION == 2
    assert inventory.section(entry).inventory_groups == ()


@pytest.mark.parametrize("names", [
    ["0"],
    ["a" * 32, "lab-a", "lab.a", "lab_a", "lab1", "dc", "site", "rack"],
])
def test_inventory_accepts_valid_groups(tmp_path, names):
    assert inventory.section(load_device(tmp_path, inventory_groups=names)).inventory_groups == tuple(names)


@pytest.mark.parametrize("names", [
    None, "lab-a", [], [f"lab-{number}" for number in range(9)],
    ["lab-a", "lab-a"], [None], [1], [{}], [""], ["Lab-a"], ["lab a"],
    ["-lab"], [".lab"], ["_lab"], ["a" * 33], ["lab\n"], ["láb"],
    ["switch"], ["router"], ["firewall"],
])
def test_inventory_refuses_invalid_groups(tmp_path, names):
    entry = load_device(tmp_path, inventory_groups=names)
    with pytest.raises(inventory.InventoryError, match="inventory_groups"):
        inventory.section(entry)
